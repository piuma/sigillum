# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""The GTK interface, built and driven without a user.

`gui/app.py` is the largest module in the tree and, until this file, the only
one with no tests at all: every regression in it was found by someone
clicking. These tests do not try to simulate clicking. They go after the
three things that break silently, where a human looking at the window would
not notice anything wrong:

* **Pango markup escaping.** `set_markup` does not raise on malformed
  markup — it logs a warning nobody reads and renders an *empty* label. A
  signer whose error message contains `&`, or a TSA URL with a query string,
  makes the line vanish instead of turning ugly. Several tests here assert
  that a hostile string survives all the way to `get_text()`.
* **The widgets ↔ `Settings` mapping.** `_collect()` and
  `_load_into_widgets()` are the only path by which the GUI persists
  anything, and `_collect()` has to preserve every field it does not
  display. A field it forgets is a setting the user silently loses by
  opening the Settings tab and pressing Save.
* **State machines with no visible state**: the format/level radios, the tab
  switcher's two-way sync, the dirty flag behind the unsaved-changes prompt.

Marked `gui` so `pytest -m "not gui"` stays the offline, GTK-free suite that
distro builders and the default CI job run. Nothing here touches the
network: $XDG_* points at a temporary tree and the update check is disabled
by environment variable, which outranks the setting.
"""
from __future__ import annotations

import sys
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

pytestmark = pytest.mark.gui

gi = pytest.importorskip("gi", reason="PyGObject not installed")
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk

if not Gtk.init_check(None)[0]:  # pragma: no cover - depends on the machine
    pytest.skip("no display: run under Xvfb to exercise the GTK layer",
                allow_module_level=True)

from fixtures import make_p12_from_chain, make_test_chain

from sigillum.core.etsi import Indication
from sigillum.core.revocation import RevocationInfo, RevocationStatus
from sigillum.core.settings import Settings, load_settings, save_settings
from sigillum.core.signer import (
    CAdESSigner,
    PAdESSigner,
    SignatureLevel,
    XAdESSigner,
)
from sigillum.core.verifier import (
    CAdESVerifier,
    PAdESVerifier,
    SignerInfo,
    XAdESVerifier,
)
from sigillum.gui import app

NOW = datetime.now(UTC)

# A string that is valid in a filename, a DN and a URL, and that Pango reads
# as broken markup. Everything the interface interpolates must survive it.
HOSTILE = "Rossi & <Figli>"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(var, str(tmp_path / var.lower()))
    monkeypatch.setenv("SIGILLUM_NO_UPDATE_CHECK", "1")


@pytest.fixture(autouse=True)
def no_dialogs(monkeypatch):
    """Record the modal dialogs instead of opening them.

    `_show_error` calls `dlg.run()`, which spins a nested main loop and
    blocks until someone clicks. A test that triggers a validation error
    would hang the suite forever.
    """
    errors: list[str] = []
    infos: list[str] = []
    monkeypatch.setattr(app, "_show_error", lambda _p, msg: errors.append(msg))
    monkeypatch.setattr(app, "_show_info",
                        lambda _p, msg, title=None: infos.append(msg))
    return {"errors": errors, "infos": infos}


@pytest.fixture
def window():
    """A plain parent for the views that need one. Never shown."""
    return Gtk.Window()


@pytest.fixture(scope="session")
def p12(tmp_path_factory):
    path = tmp_path_factory.mktemp("gui-p12") / "signer.p12"
    path.write_bytes(make_p12_from_chain(make_test_chain(), password="test"))
    return path


def labels(widget) -> list[str]:
    """Every `Gtk.Label` under *widget*, as the user would read it.

    `get_text()` and not `get_label()` on purpose: `get_label()` returns the
    markup that was handed in, so it would pass even when Pango refused to
    parse it and the user sees nothing. `get_text()` is the rendered result.
    """
    found: list[str] = []
    if isinstance(widget, Gtk.Label):
        found.append(widget.get_text())
    if isinstance(widget, Gtk.Container):
        for child in widget.get_children():
            found.extend(labels(child))
    return found


def signer_info(**kwargs) -> SignerInfo:
    """A signer that passes every check, so each test states only its case."""
    defaults = dict(
        subject="CN=Test Signer", issuer="CN=Test CA", serial="01",
        hash_valid=True, signature_valid=True, cert_trusted=True,
        not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=365),
        revocation=RevocationInfo(status=RevocationStatus.GOOD,
                                  source="embedded-ocsp"),
    )
    defaults.update(kwargs)
    return SignerInfo(**defaults)


# ---------------------------------------------------------------------------
# Module-level helpers: no widgets involved
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "expected"), [
    ("a.pdf", "PAdES"), ("A.PDF", "PAdES"),
    ("a.xml", "XAdES"), ("a.p7m", "CAdES"),
    ("a.tsr", "TSR"), ("a.tsd", "TSD"),
    ("a.odt", "CAdES"), ("a", "CAdES"),
])
def test_detect_format(name, expected):
    assert app._detect_format(Path(name)) == expected


@pytest.mark.parametrize(("name", "fmt", "expected"), [
    ("report.pdf", "PAdES", "report-signed.pdf"),
    ("data.xml", "XAdES", "data-signed.xml"),
    ("report.pdf", "CAdES", "report.pdf.p7m"),
    ("notes.txt", "CAdES", "notes.txt.p7m"),
])
def test_default_output_path(name, fmt, expected):
    assert app._default_output_path(Path(name), fmt).name == expected


def test_default_output_path_avoids_a_double_p7m():
    """Countersigning an already-enveloped file must not produce
    `doc.pdf.p7m.p7m`."""
    out = app._default_output_path(Path("doc.pdf.p7m"), "CAdES")
    assert out.name == "doc.pdf-signed.p7m"


@pytest.mark.parametrize(("fmt", "cls"), [
    ("PAdES", PAdESSigner), ("XAdES", XAdESSigner), ("CAdES", CAdESSigner),
])
def test_build_signer(fmt, cls):
    assert isinstance(app._build_signer(fmt), cls)


@pytest.mark.parametrize(("fmt", "cls"), [
    ("PAdES", PAdESVerifier), ("XAdES", XAdESVerifier), ("CAdES", CAdESVerifier),
])
def test_build_verifier(fmt, cls):
    verifier = app._build_verifier(fmt, [], [], check_revocation=True)
    assert isinstance(verifier, cls)


def test_build_signer_and_verifier_agree_on_the_format_names():
    """`_detect_format` produces the strings both factories consume. A name
    only one of them knows means signing and verifying disagree about what
    the file is."""
    for name in ("x.pdf", "x.xml", "x.p7m", "x.bin"):
        fmt = app._detect_format(Path(name))
        assert app._build_signer(fmt) is not None
        assert app._build_verifier(fmt, [], []) is not None


def test_country_label():
    assert app._country_label("it") == "IT — Italy"
    assert app._country_label("ZZ") == "ZZ", "unknown codes stay bare"


def test_every_lotl_country_has_a_label():
    """The dropdown falls back to the bare code for anything missing here,
    which looks like a bug to the user."""
    from sigillum.core.settings import LOTL_COUNTRIES

    missing = set(LOTL_COUNTRIES) - set(app.LOTL_COUNTRY_LABELS)
    assert not missing, f"no display name for {sorted(missing)}"


def test_default_pkcs11_lib_is_one_of_the_candidates():
    assert app._default_pkcs11_lib() in app.DEFAULT_PKCS11_LIBS


# ---------------------------------------------------------------------------
# Pango markup escaping
# ---------------------------------------------------------------------------

def test_a_signer_error_containing_markup_still_reaches_the_user():
    """The regression this file was written for.

    `set_markup` on invalid markup logs a warning and renders an empty
    label. The error line is the single most important thing on the panel —
    losing it to an unescaped ampersand is worse than showing it unstyled.
    """
    view = app.VerifyView(Gtk.Window())
    info = signer_info(signature_valid=False,
                       errors=[f"chain not trusted: issuer {HOSTILE}"])
    rendered = labels(view._render_signer(1, info))
    assert any(HOSTILE in line for line in rendered), (
        f"the error was swallowed by the markup parser: {rendered}"
    )


def test_the_device_description_may_contain_an_ampersand(window, p12, tmp_path):
    """A certificate stored under a path like `/home/me/A & B/cert.p12`."""
    directory = tmp_path / HOSTILE
    directory.mkdir()
    cert = directory / "cert.p12"
    cert.write_bytes(p12.read_bytes())
    save_settings(Settings(source="file", file_path=str(cert)))

    view = app.SignView(window)
    view.refresh_from_settings()
    assert any("A & B" in line or HOSTILE in line for line in labels(view)), (
        "the configured device vanished from the Sign tab"
    )


def test_a_tsa_url_with_a_query_string_survives(window):
    """`?a=1&b=2` is a perfectly ordinary TSA URL and classic broken markup."""
    url = "https://tsa.example.org/tsr?policy=1&alg=sha256"
    save_settings(Settings(tsa_url=url))

    mark = app.MarkView(window)
    mark.refresh_from_settings()
    assert any(url in line for line in labels(mark))

    sign = app.SignView(window)
    sign.refresh_from_settings()
    for level, radio in sign._level_radios:
        if level is SignatureLevel.T:
            radio.set_active(True)
    sign._refresh_level_hint()
    assert any(url in line for line in labels(sign))


def test_signing_a_document_through_the_gui(window, tmp_path, p12, no_dialogs):
    """The one end-to-end pass through the Sign tab: configure a device,
    choose a file, press Sign, read the confirmation.

    The folder is named with an ampersand on purpose — the success line
    names the output path, and that is the second place markup escaping has
    to hold. A signature that succeeds while the interface reports nothing
    looks, to the user, exactly like one that failed.
    """
    from fixtures import make_minimal_pdf

    directory = tmp_path / HOSTILE
    directory.mkdir()
    source = directory / "document.pdf"
    source.write_bytes(make_minimal_pdf())
    save_settings(Settings(source="file", file_path=str(p12)))

    view = app.SignView(window)
    view.refresh_from_settings()
    view._doc_chooser.set_filename(str(source))
    view._sync_format_radios(source)
    view._sign_output_name.set_text("document-signed.pdf")
    view._secret.set_text("test")
    view._on_sign_clicked(None)

    assert not no_dialogs["errors"], no_dialogs["errors"]
    signed = directory / "document-signed.pdf"
    assert signed.is_file(), "the Sign button produced no file"
    assert PAdESVerifier().verify(signed).signers, "no signature in the output"
    assert HOSTILE in view._status.get_text(), (
        f"the confirmation line rendered as {view._status.get_text()!r}"
    )
    assert view._secret.get_text() == "", "the password was left in the field"


# ---------------------------------------------------------------------------
# VerifyView._render_signer
# ---------------------------------------------------------------------------

def test_render_signer_shows_the_etsi_status(window):
    view = app.VerifyView(window)
    rendered = labels(view._render_signer(1, signer_info()))
    assert any("ETSI EN 319 102-1" in line and "TOTAL-PASSED" in line
               for line in rendered), rendered


def test_render_signer_etsi_colour_matches_the_indication(window):
    """Green, red and amber must line up with PASSED / FAILED / INDETERMINATE —
    a panel whose colour contradicts its text is worse than no colour."""
    view = app.VerifyView(window)

    def markup_of(info) -> str:
        frame = view._render_signer(1, info)
        found = []

        def walk(w):
            if isinstance(w, Gtk.Label) and "ETSI" in (w.get_text() or ""):
                found.append(w.get_label())
            if isinstance(w, Gtk.Container):
                for c in w.get_children():
                    walk(c)

        walk(frame)
        assert found, "no ETSI line rendered"
        return found[0]

    colours = {
        Indication.TOTAL_PASSED: "#2a7",
        Indication.TOTAL_FAILED: "#c33",
        Indication.INDETERMINATE: "#a70",
    }
    assert colours[Indication.TOTAL_PASSED] in markup_of(signer_info())
    assert colours[Indication.TOTAL_FAILED] in markup_of(signer_info(hash_valid=False))
    assert colours[Indication.INDETERMINATE] in markup_of(
        signer_info(revocation=RevocationInfo(status=RevocationStatus.NOT_CHECKED)))


def test_render_signer_gives_a_bare_timestamp_no_etsi_status(window):
    """A standalone RFC 3161 token is not an AdES signature; EN 319 102-1
    does not describe it, so it gets no status rather than a wrong one."""
    view = app.VerifyView(window)
    token = SignerInfo(subject="", issuer="", serial="",
                       timestamp=NOW, tsa_subject="CN=Test TSA",
                       timestamp_trusted=True)
    rendered = labels(view._render_signer(1, token))
    assert not any("ETSI" in line for line in rendered), rendered
    assert any("Timestamp" in line for line in rendered)


def test_render_signer_marks_an_invalid_signature(window):
    view = app.VerifyView(window)
    rendered = labels(view._render_signer(1, signer_info(signature_valid=False)))
    assert any("✗" in line for line in rendered)
    assert any("KO" in line for line in rendered)


def test_render_coverage_flags_a_modified_pdf(window):
    """A valid signature over part of a file is exactly the case a user must
    not read as "signed"."""
    from sigillum.core.pdf_coverage import Coverage

    view = app.VerifyView(window)
    coverage = Coverage(total_bytes=500, signed_bytes=100, whole_file=False)
    assert coverage.modified is True
    rendered = " ".join(labels(view._render_coverage(coverage)))
    assert "⚠" in rendered or "Modified" in rendered


def test_render_coverage_does_not_cry_wolf_over_appended_validation_data(window):
    """A PAdES-LT tail is appended *by design*; flagging it as tampering
    would teach the user to ignore the banner that matters."""
    from sigillum.core.pdf_coverage import TRAILING_VALIDATION_DATA, Coverage

    view = app.VerifyView(window)
    coverage = Coverage(total_bytes=500, signed_bytes=400, whole_file=False,
                        trailing=TRAILING_VALIDATION_DATA)
    assert coverage.modified is False
    rendered = " ".join(labels(view._render_coverage(coverage)))
    assert "⚠" not in rendered


# ---------------------------------------------------------------------------
# SettingsView: the widgets ↔ Settings mapping
# ---------------------------------------------------------------------------

def test_collect_preserves_fields_the_view_does_not_show(window, p12):
    """`_collect()` starts from the file on disk and overwrites only what it
    displays. A field it forgets is one the user loses by pressing Save."""
    save_settings(Settings(
        source="file", file_path=str(p12),
        country="DE", tsl_active_countries=["DE", "AT"],
        signature_position="top-left",
        tsl_imports={"DE": "2026-01-01T00:00:00+00:00"},
    ))
    view = app.SettingsView(window)
    collected = view._collect()

    assert collected is not None
    assert collected.country == "DE"
    assert collected.tsl_active_countries == ["DE", "AT"]
    assert collected.signature_position == "top-left"
    assert collected.tsl_imports == {"DE": "2026-01-01T00:00:00+00:00"}


def test_collect_roundtrips_the_tsa_credentials(window, p12):
    save_settings(Settings(source="file", file_path=str(p12)))
    view = app.SettingsView(window)
    view._tsa_url.set_text("  https://tsa.example.org/tsr  ")
    view._tsa_username.set_text("alice")
    view._tsa_password.set_text("s3cret")

    collected = view._collect()
    assert collected.tsa_url == "https://tsa.example.org/tsr", "URL not trimmed"
    assert collected.tsa_username == "alice"
    assert collected.tsa_password == "s3cret"


def test_collect_refuses_a_file_source_with_no_file(window, no_dialogs):
    view = app.SettingsView(window)
    view._radio_file.set_active(True)
    assert view._collect() is None
    assert no_dialogs["errors"], "refused without telling the user why"


def test_collect_refuses_a_token_with_no_driver_path(window, no_dialogs):
    view = app.SettingsView(window)
    view._radio_token.set_active(True)
    view._pkcs11_lib.set_text("")
    assert view._collect() is None
    assert no_dialogs["errors"]


def test_collect_keeps_the_saved_cert_id_when_the_combo_is_empty(window):
    """Re-opening Settings without the token plugged in and pressing Save
    must not wipe the certificate chosen last time."""
    save_settings(Settings(source="pkcs11",
                           pkcs11_library="/usr/lib/opensc-pkcs11.so",
                           pkcs11_cert_id="02:abcdef",
                           pkcs11_cert_subject="CN=Saved"))
    view = app.SettingsView(window)
    collected = view._collect()
    assert collected is not None
    assert collected.pkcs11_cert_id == "02:abcdef"


def test_switching_to_a_token_clears_the_file_path(window, tmp_path):
    """The two sources are exclusive; a leftover path makes `describe()` and
    the signing code disagree about which device is active."""
    save_settings(Settings(source="file", file_path=str(tmp_path / "old.p12")))
    view = app.SettingsView(window)
    view._radio_token.set_active(True)
    view._pkcs11_lib.set_text("/usr/lib/opensc-pkcs11.so")
    view._token_cert_ids = ["02:abcdef"]
    view._token_cert_subjects = ["CN=Token"]
    view._token_cert_combo.append_text("CN=Token  [02:abcdef]")
    view._token_cert_combo.set_active(0)

    collected = view._collect()
    assert collected.source == "pkcs11"
    assert collected.file_path == ""


def test_load_into_widgets_clears_the_dirty_flag(window, p12):
    """Programmatic widget changes fire the same signals as typing. Without
    the reset, every tab switch would pop the unsaved-changes dialog."""
    save_settings(Settings(source="file", file_path=str(p12)))
    view = app.SettingsView(window)
    view._mark_dirty()
    assert view._dirty is True

    view.refresh_from_settings()
    assert view._dirty is False


def test_user_edits_set_the_dirty_flag(window):
    view = app.SettingsView(window)
    assert view._dirty is False
    view._tsa_url.set_text("https://tsa.example.org/tsr")
    assert view._dirty is True, "editing the TSA URL left the view looking clean"


def test_confirm_leave_is_silent_when_nothing_changed(window):
    view = app.SettingsView(window)
    assert view.confirm_leave() is True


def test_save_writes_the_settings_file(window, p12):
    view = app.SettingsView(window)
    view._radio_file.set_active(True)
    view._cert_chooser.set_filename(str(p12))
    view._tsa_url.set_text("https://tsa.example.org/tsr")
    view._on_save_clicked(None)

    assert view._dirty is False
    reloaded = load_settings()
    assert reloaded.source == "file"
    assert reloaded.file_path == str(p12)
    assert reloaded.tsa_url == "https://tsa.example.org/tsr"


# ---------------------------------------------------------------------------
# SignView: format and level
# ---------------------------------------------------------------------------

def test_format_radios_follow_the_chosen_document(window):
    view = app.SignView(window)

    view._sync_format_radios(Path("report.pdf"))
    assert view._selected_signature_format() == "PAdES"
    assert view._fmt_pades.get_sensitive() is True
    assert view._fmt_xades.get_sensitive() is False

    view._sync_format_radios(Path("data.xml"))
    assert view._selected_signature_format() == "XAdES"

    view._sync_format_radios(Path("archive.zip"))
    assert view._selected_signature_format() == "CAdES"
    assert view._fmt_pades.get_sensitive() is False


def test_cades_is_always_available(window):
    """Any file can be enveloped in a .p7m, including a PDF and an XML."""
    view = app.SignView(window)
    for name in ("report.pdf", "data.xml", "archive.zip"):
        view._sync_format_radios(Path(name))
        assert view._fmt_cades.get_sensitive() is True


def test_the_visible_signature_is_pades_only(window):
    """CAdES and XAdES have no page to draw on. Leaving the checkbox ticked
    would promise a stamp that never appears."""
    view = app.SignView(window)
    view._sync_visible_sensitivity("PAdES")
    view._visible_checkbox.set_active(True)

    view._sync_visible_sensitivity("CAdES")
    assert view._visible_checkbox.get_sensitive() is False
    assert view._visible_checkbox.get_active() is False


def test_selected_signature_level(window):
    view = app.SignView(window)
    for level, radio in view._level_radios:
        radio.set_active(True)
        assert view._selected_signature_level() is level


def test_level_hint_warns_when_t_has_no_tsa(window):
    """T and LT both need a TSA. Saying so before the user presses Sign is
    the difference between a hint and a failure dialog."""
    save_settings(Settings())
    view = app.SignView(window)
    view.refresh_from_settings()
    for level, radio in view._level_radios:
        if level is SignatureLevel.T:
            radio.set_active(True)
    view._refresh_level_hint()
    assert "TSA" in view._tsa_hint.get_text()


def test_sign_button_is_disabled_without_a_device(window):
    save_settings(Settings())
    view = app.SignView(window)
    view.refresh_from_settings()
    assert view._sign_button.get_sensitive() is False


def test_sign_button_is_enabled_once_a_device_is_configured(window, p12):
    save_settings(Settings(source="file", file_path=str(p12)))
    view = app.SignView(window)
    view.refresh_from_settings()
    assert view._sign_button.get_sensitive() is True


# ---------------------------------------------------------------------------
# CryptView
# ---------------------------------------------------------------------------

def test_crypt_view_builds_in_both_modes(window):
    assert app.CryptView(window, mode="encrypt")._is_encrypt() is True
    assert app.CryptView(window, mode="decrypt")._is_encrypt() is False


def test_encrypt_default_extension_follows_the_mode(window):
    view = app.CryptView(window, mode="encrypt")
    assert view._default_ext() in (".enc", ".p7e")


def test_decrypt_hint_names_the_detected_format(window, p12):
    save_settings(Settings(source="file", file_path=str(p12)))
    view = app.CryptView(window, mode="decrypt")
    view._dec_format = "symmetric"
    view._refresh_decrypt_layout(load_settings())
    assert "password" in view._dec_format_hint.get_text().lower()

    view._dec_format = "asymmetric"
    view._refresh_decrypt_layout(load_settings())
    assert view._dec_format_hint.get_text(), "the asymmetric hint rendered empty"


# ---------------------------------------------------------------------------
# Window and tab switcher
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def application():
    """One registered `Gtk.Application` for the whole file.

    Session-scoped because registering a second one under the same id fails
    on the session bus with "an object is already exported".
    """
    instance = Gtk.Application(application_id="org.piumalab.SigillumTest")
    instance.register()
    return instance


@pytest.fixture
def main_window(application):
    """The real window, with all six tabs built.

    The idle sources the constructor schedules (TSL refresh, update check)
    never run: no main loop is started in these tests, which is also what
    keeps them offline.
    """
    win = app.SigillumWindow(application)
    # A Stack reports no visible child until its children are shown; the
    # window itself is never mapped.
    win._stack.show_all()
    yield win
    win.destroy()


def test_the_window_builds_every_tab(main_window):
    names = {main_window._stack.get_child_by_name(n) is not None
             for n in ("sign", "verify", "mark", "encrypt", "decrypt", "settings")}
    assert names == {True}


def test_set_active_tab(main_window):
    for name in ("verify", "mark", "encrypt", "decrypt", "settings", "sign"):
        main_window.set_active_tab(name)
        assert main_window._stack.get_visible_child_name() == name


def test_the_switcher_follows_the_stack(main_window):
    """Ctrl+1…6 drive the Stack directly; the toggle buttons in the header
    have to follow or the highlight points at the wrong tab."""
    switcher = main_window.get_titlebar().get_custom_title()
    main_window.set_active_tab("encrypt")
    active = {name for name, btn in switcher._buttons.items() if btn.get_active()}
    assert active == {"encrypt"}


def test_the_stack_follows_the_switcher(main_window):
    """And the other way round, without the two bouncing off each other."""
    switcher = main_window.get_titlebar().get_custom_title()
    switcher._buttons["verify"].set_active(True)
    assert main_window._stack.get_visible_child_name() == "verify"


def test_leaving_settings_with_no_changes_does_not_prompt(main_window):
    """`confirm_leave` would otherwise call `dlg.run()` and hang the suite —
    which is exactly what a user would experience as a spurious prompt."""
    main_window.set_active_tab("settings")
    main_window.set_active_tab("sign")
    assert main_window._stack.get_visible_child_name() == "sign"


def test_leaving_settings_with_unsaved_changes_can_be_cancelled(main_window,
                                                                monkeypatch):
    monkeypatch.setattr(main_window._settings_view, "confirm_leave", lambda: False)
    main_window.set_active_tab("settings")
    main_window._settings_view._mark_dirty()
    main_window.set_active_tab("sign")
    assert main_window._stack.get_visible_child_name() == "settings", (
        "cancelling the prompt did not keep the user on Settings"
    )


def test_a_cancelled_leave_does_not_re_prompt(main_window, monkeypatch):
    """Restoring the Stack fires `notify::visible-child` again. Without the
    `_reverting_tab` guard the dialog would reappear immediately."""
    calls = []

    def confirm():
        calls.append(1)
        return False

    monkeypatch.setattr(main_window._settings_view, "confirm_leave", confirm)
    main_window.set_active_tab("settings")
    main_window.set_active_tab("sign")
    assert calls == [1], f"the prompt ran {len(calls)} times"


# ---------------------------------------------------------------------------
# Update banner
# ---------------------------------------------------------------------------

def test_update_banner_stays_down_when_up_to_date(main_window):
    from sigillum.core.update import UpdateInfo

    main_window._on_update_check_done(UpdateInfo(current="1.0.0", latest="1.0.0"),
                                      manual=True)
    assert main_window._update_bar.get_visible() is False


def test_update_banner_announces_a_newer_release(main_window):
    from sigillum.core.update import UpdateInfo

    main_window._on_update_check_done(UpdateInfo(current="1.0.0", latest="9.9.9"),
                                      manual=False)
    assert main_window._update_bar.get_visible() is True
    text = main_window._update_bar_label.get_text()
    assert "9.9.9" in text and "1.0.0" in text


def test_a_failed_update_check_says_nothing(main_window):
    """`check()` returning None means the network failed. A banner about a
    failed version check is noise in the middle of signing a document."""
    main_window._on_update_check_done(None, manual=False)
    assert main_window._update_bar.get_visible() is False


# ---------------------------------------------------------------------------
# Opening a file from outside — a file manager, or `sigillum gui <file>`
# ---------------------------------------------------------------------------

def _sign_to(src: Path, dst: Path, p12: Path, signer) -> Path:
    """Sign `src` into `dst` with the test PKCS#12, the way the core API wants."""
    from sigillum.core.credentials import FileProvider
    from sigillum.core.signer import SignOptions
    cred = FileProvider(p12).unlock(str(p12), "test")
    signer.sign(input_path=src, output_path=dst, credential=cred,
                options=SignOptions(level=SignatureLevel.B))
    return dst


@pytest.mark.parametrize("name, expected", [
    ("contract.p7m", "verify"),
    ("contract.p7s", "verify"),
    ("receipt.tsr", "verify"),
    ("receipt.tsd", "verify"),
    ("secrets.enc", "decrypt"),
    ("secrets.p7e", "decrypt"),
    ("notes.txt", "sign"),
    ("archive.zip", "sign"),
    ("no-extension", "sign"),
])
def test_tab_for_file_routes_by_extension(tmp_path, name, expected):
    """Extensions that only ever name a signed artefact, or one of our own
    containers, decide on their own."""
    path = tmp_path / name
    path.write_bytes(b"irrelevant")
    assert app._tab_for_file(path) == expected


def test_an_unsigned_pdf_opens_in_sign(tmp_path):
    from fixtures import make_minimal_pdf
    path = tmp_path / "draft.pdf"
    path.write_bytes(make_minimal_pdf())
    assert app._tab_for_file(path) == "sign"


def test_a_signed_pdf_opens_in_verify(tmp_path, p12):
    """A `.pdf` is the one extension that is genuinely ambiguous, so the file
    is sniffed. Signing it must flip the answer."""
    from fixtures import make_minimal_pdf
    path = tmp_path / "contract.pdf"
    path.write_bytes(make_minimal_pdf())
    assert app._tab_for_file(path) == "sign"

    signed = _sign_to(path, tmp_path / "contract-signed.pdf", p12, PAdESSigner())
    assert app._tab_for_file(signed) == "verify"


def test_an_unsigned_xml_opens_in_sign(tmp_path):
    path = tmp_path / "data.xml"
    path.write_bytes(b"<?xml version='1.0'?><invoice><total>10</total></invoice>")
    assert app._tab_for_file(path) == "sign"


def test_a_signed_xml_opens_in_verify(tmp_path, p12):
    path = tmp_path / "data.xml"
    path.write_bytes(b"<?xml version='1.0'?><invoice><total>10</total></invoice>")
    signed = _sign_to(path, tmp_path / "data-signed.xml", p12, XAdESSigner())
    assert app._tab_for_file(signed) == "verify"


def test_an_unreadable_file_falls_back_to_sign(tmp_path):
    """Erring towards `sign` is deliberate: it is the tab that destroys
    nothing if the guess is wrong."""
    assert app._tab_for_file(tmp_path / "does-not-exist.pdf") == "sign"


def test_open_file_loads_the_document_and_switches_tab(main_window, tmp_path):
    from fixtures import make_minimal_pdf
    path = tmp_path / HOSTILE / "draft.pdf"
    path.parent.mkdir()
    path.write_bytes(make_minimal_pdf())

    main_window.open_file(path)

    assert main_window._stack.get_visible_child_name() == "sign"
    assert main_window._sign_view._doc_chooser.get_filename() == str(path)
    # load_file goes through the same handler a click would, so the output
    # name must already be filled in.
    assert main_window._sign_view._sign_output_name.get_text() == "draft-signed.pdf"


def test_open_file_sends_a_signed_document_to_verify(main_window, tmp_path, p12):
    from fixtures import make_minimal_pdf
    source = tmp_path / "contract.pdf"
    source.write_bytes(make_minimal_pdf())
    signed = _sign_to(source, tmp_path / "contract-signed.pdf", p12, PAdESSigner())

    main_window.open_file(signed)

    assert main_window._stack.get_visible_child_name() == "verify"
    assert main_window._verify_view._file_chooser.get_filename() == str(signed)


def test_open_file_sends_an_encrypted_file_to_decrypt(main_window, tmp_path):
    from sigillum.core.crypto import encrypt_symmetric
    path = tmp_path / "secrets.enc"
    path.write_bytes(encrypt_symmetric(b"payload", "pw"))

    main_window.open_file(path)

    assert main_window._stack.get_visible_child_name() == "decrypt"
    assert main_window._decrypt_view._dec_file_chooser.get_filename() == str(path)


def test_the_desktop_entry_passes_the_file_through():
    """The feature dies silently if `%f` or MimeType is dropped from the
    .desktop file: the entry still launches, it just stops receiving the
    file, and nothing else in the tree would notice."""
    entry = Path(__file__).resolve().parent.parent / (
        "packaging/flatpak/io.github.piuma.sigillum.desktop"
    )
    text = entry.read_text(encoding="utf-8")
    exec_line = next(ln for ln in text.splitlines() if ln.startswith("Exec="))
    assert exec_line.endswith(" %f"), exec_line
    # `sigillum <path>` alone would be parsed as a subcommand and rejected.
    assert exec_line.startswith("Exec=sigillum gui "), exec_line

    mime_line = next(ln for ln in text.splitlines() if ln.startswith("MimeType="))
    declared = {t for t in mime_line[len("MimeType="):].split(";") if t}
    assert {"application/pdf", "application/pkcs7-mime"} <= declared
    # Sigillum would otherwise appear in the "Open with" menu of every text
    # file on the machine.
    assert "text/plain" not in declared


# ---------------------------------------------------------------------------
# The signature-box preview must say what the PDF will say
# ---------------------------------------------------------------------------

def test_the_preview_and_the_stamp_share_one_implementation():
    """The preview used to be drawn by hand and had drifted from the stamp:
    it showed the CN where the PDF showed the whole DN, and labelled the date
    with a hardcoded Italian string. Both now come from `appearance_lines`."""
    from sigillum.core.signer import appearance_lines
    assert app.appearance_lines is appearance_lines


def stamp_text(pdf: Path) -> str:
    """The text drawn inside the visible signature, decoded.

    Two traps, both of which make a careless assertion pass whatever the
    stamp actually says. endesive writes the text as UTF-16BE glyph codes
    inside PDF string literals, so searching the file for a name as plain
    bytes finds nothing; and `(...)` byte runs occur all over a PDF,
    compressed image data included, so the search has to be confined to the
    one stream holding the text operators.
    """
    import re
    import zlib
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream",
                             pdf.read_bytes(), re.DOTALL):
        raw = match.group(1)
        with suppress(zlib.error):
            raw = zlib.decompress(raw)
        if b"BT" in raw and b"Tj" in raw:
            drawn = re.findall(rb"\((.*?)\)\s*Tj", raw, re.DOTALL)
            return "\n".join(s.decode("utf-16-be", errors="replace")
                              for s in drawn)
    raise AssertionError("no text-bearing stream in the signed PDF")


def sign_visibly(source: Path, signed: Path, p12: Path, **opts) -> Path:
    from sigillum.core.credentials import FileProvider
    from sigillum.core.signer import SignOptions
    cred = FileProvider(p12).unlock(str(p12), "test")
    PAdESSigner().sign(
        input_path=source, output_path=signed, credential=cred,
        options=SignOptions(level=SignatureLevel.B, visible=True, **opts),
    )
    return signed


def test_a_signed_pdf_shows_the_holders_name_not_the_dn(tmp_path, p12):
    """An Italian qualified certificate puts the fiscal code and the
    certificate serial in the CN, and the readable name in givenName and
    surname. The person receiving the document needs a name, not a subject."""
    from fixtures import make_minimal_pdf

    from sigillum.core.credentials import FileProvider
    from sigillum.core.signer import signer_display_name

    source = tmp_path / "letter.pdf"
    source.write_bytes(make_minimal_pdf())
    signed = sign_visibly(source, tmp_path / "letter-signed.pdf", p12)

    cred = FileProvider(p12).unlock(str(p12), "test")
    drawn = stamp_text(signed)
    assert signer_display_name(cred.certificate.subject) in drawn
    # The whole RFC 4514 subject is what used to be stamped — in the bug
    # report, four unreadable lines of it.
    assert cred.certificate.subject.rfc4514_string() not in drawn
    assert "Digitally signed by:" in drawn


def test_the_logo_variant_stamps_the_same_text(tmp_path, p12):
    """The same certificate used to show a different name depending on
    whether a logo was attached: with one, endesive rendered the bare CN
    under its own English labels."""
    from fixtures import make_minimal_pdf
    from PIL import Image
    logo = tmp_path / "logo.png"
    Image.new("RGB", (40, 20), "white").save(logo)
    source = tmp_path / "letter.pdf"
    source.write_bytes(make_minimal_pdf())

    plain = sign_visibly(source, tmp_path / "a.pdf", p12)
    with_logo = sign_visibly(source, tmp_path / "b.pdf", p12,
                             signature_image=str(logo))

    # The clock may tick between the two signatures; compare the lines that
    # do not carry a timestamp.
    def without_date(text):
        return [ln for ln in text.splitlines() if not ln.startswith("Date:")]

    assert without_date(stamp_text(plain)) == without_date(stamp_text(with_logo))


@pytest.mark.parametrize("given, surname, cn, expected", [
    ("DANILO", "ABBASCIANO", "BBSDNL82T27I838U/6120043", "DANILO ABBASCIANO"),
    ("", "", "Mario Rossi", "Mario Rossi"),
    ("DANILO", "", "fallback", "DANILO"),
    ("", "ABBASCIANO", "fallback", "ABBASCIANO"),
])
def test_signer_display_name_prefers_the_readable_attributes(
    given, surname, cn, expected,
):
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    from sigillum.core.signer import signer_display_name

    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if given:
        attrs.append(x509.NameAttribute(NameOID.GIVEN_NAME, given))
    if surname:
        attrs.append(x509.NameAttribute(NameOID.SURNAME, surname))
    assert signer_display_name(x509.Name(attrs)) == expected


def test_signer_display_name_survives_a_subject_with_neither():
    """A certificate with no CN and no name attributes must still produce a
    line rather than a blank one."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    from sigillum.core.signer import signer_display_name

    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme")])
    assert signer_display_name(subject) == subject.rfc4514_string()


def test_the_real_italian_subject_round_trips_into_a_name():
    """The preview rebuilds the Name from the subject cached in settings.
    Italian certificates render givenName and surname as numeric OIDs, which
    `from_rfc4514_string` has to read back."""
    from cryptography import x509

    from sigillum.core.signer import signer_display_name

    dn = ("CN=BBSDNL82T27I838U/6120043728575004.ISllNtx7W8ukAvjMoXrtksIIen4=,"
          "2.5.4.42=DANILO,2.5.4.4=ABBASCIANO,OU=REGIONE LAZIO,"
          "O=Actalis S.p.A.,C=IT")
    assert signer_display_name(x509.Name.from_rfc4514_string(dn)) == "DANILO ABBASCIANO"


def test_the_date_label_goes_through_gettext():
    """The preview hardcoded `f"Data: {date}"`, so it said Italian in an
    English interface and could never be translated into anything else."""
    from sigillum.core.signer import appearance_date, appearance_lines
    source = Path(app.__file__).read_text(encoding="utf-8")
    assert '"Data: ' not in source and "'Data: " not in source

    lines = appearance_lines("Mario Rossi", appearance_date())
    assert lines[1] == "Mario Rossi"
    assert lines[2].endswith(appearance_date()[-3:])  # the timezone survived
    assert len(lines) == 3
    assert appearance_lines("x", "d", "perché")[-1].endswith("perché")


def test_the_stamped_date_matches_the_signature_date(tmp_path, p12):
    """The stamp used to read its own `datetime.now()`, taken after the one
    written to /M, so across a minute boundary the visible date and the
    signature disagreed about when the document was signed."""
    import re

    from fixtures import make_minimal_pdf
    source = tmp_path / "letter.pdf"
    source.write_bytes(make_minimal_pdf())
    signed = sign_visibly(source, tmp_path / "letter-signed.pdf", p12)

    stamped = next(ln for ln in stamp_text(signed).splitlines()
                   if ln.startswith("Date:"))
    # /M holds `D:YYYYMMDDHHMMSS+00'00'` in UTC, with the colon written as
    # the octal escape \\072 that PDF string syntax requires. The stamp is in
    # local time, so compare the instant and not the digits.
    found = re.search(rb"/M\s*\(D\\072(\d{14})", signed.read_bytes())
    assert found is not None, "no /M entry in the signature dictionary"
    expected = datetime.strptime(found.group(1).decode(), "%Y%m%d%H%M%S")
    expected = expected.replace(tzinfo=UTC)
    assert stamped.endswith(expected.astimezone().strftime("%Y-%m-%d %H:%M %Z"))


# ---------------------------------------------------------------------------
# The MIME package that makes Sigillum's own formats openable
# ---------------------------------------------------------------------------

PACKAGING = Path(__file__).resolve().parent.parent / "packaging" / "flatpak"
MIME_XML = PACKAGING / "io.github.piuma.sigillum.xml"
DESKTOP = PACKAGING / "io.github.piuma.sigillum.desktop"
MIME_NS = "{http://www.freedesktop.org/standards/shared-mime-info}"


def mime_types_defined() -> dict:
    """Every type our MIME package defines, mapped to its element."""
    import xml.etree.ElementTree as ET
    # Our own file, committed in this repository — not input.
    root = ET.parse(MIME_XML).getroot()  # noqa: S314
    return {el.get("type"): el for el in root.findall(f"{MIME_NS}mime-type")}


def desktop_mime_types() -> list[str]:
    line = next(ln for ln in DESKTOP.read_text(encoding="utf-8").splitlines()
                if ln.startswith("MimeType="))
    return [t for t in line[len("MimeType="):].split(";") if t]


def test_the_encrypted_container_matches_its_own_magic():
    """The rule identifies a `.enc` by content, so if `_MAGIC` in crypto.py
    ever changes, this file silently stops recognising anything Sigillum
    writes — with no error anywhere to say so."""
    from sigillum.core.crypto import encrypt_symmetric

    element = mime_types_defined()["application/x-sigillum-encrypted"]
    match = element.find(f"{MIME_NS}magic/{MIME_NS}match")
    assert match.get("type") == "string"
    assert match.get("offset") == "0"

    declared = match.get("value").encode()
    assert encrypt_symmetric(b"payload", "pw").startswith(declared)


def test_the_container_rule_claims_no_extension():
    """`.enc` belongs to no one, and a glob would claim every unrelated
    tool's files — verified: with one, another tool's `.enc` was reported as
    ours. The magic identifies our files whatever they are named."""
    element = mime_types_defined()["application/x-sigillum-encrypted"]
    assert element.find(f"{MIME_NS}glob") is None


def test_every_declared_desktop_type_exists_somewhere():
    """A type named in the desktop entry but defined nowhere is a menu entry
    that never appears, and nothing else in the tree would notice."""
    ours = set(mime_types_defined())
    system = Path("/usr/share/mime/packages/freedesktop.org.xml")
    if not system.is_file():  # pragma: no cover - depends on the machine
        pytest.skip("shared-mime-info is not installed")
    known = system.read_text(encoding="utf-8")

    for declared in desktop_mime_types():
        assert declared in ours or f'type="{declared}"' in known, (
            f"{declared} is offered by the desktop entry but defined nowhere"
        )


def test_our_own_formats_are_offered_by_the_desktop_entry():
    """Defining a type and then not listing it is the same failure the other
    way round: the system knows what the file is and still offers nothing."""
    offered = set(desktop_mime_types())
    for declared in mime_types_defined():
        assert declared in offered, f"{declared} is defined but never offered"


@pytest.mark.parametrize("mime_type, suffix", [
    ("application/timestamp-reply", "*.tsr"),
    ("application/timestamped-data", "*.tsd"),
    ("application/pkcs7-mime", "*.p7e"),
])
def test_the_timestamp_and_cms_globs_are_declared(mime_type, suffix):
    element = mime_types_defined()[mime_type]
    globs = {g.get("pattern") for g in element.findall(f"{MIME_NS}glob")}
    assert suffix in globs


def test_an_extensionless_container_still_opens_in_decrypt(tmp_path):
    """The MIME rule identifies our container by its magic, so a file
    manager will offer Sigillum for one with no extension at all. Routing by
    extension alone would then answer with the Sign tab."""
    from sigillum.core.crypto import encrypt_symmetric
    path = tmp_path / "no-extension-at-all"
    path.write_bytes(encrypt_symmetric(b"payload", "pw"))
    assert app._tab_for_file(path) == "decrypt"


def test_a_renamed_container_opens_in_decrypt(tmp_path):
    """Content beats a misleading name, the same way the MIME rule does."""
    from sigillum.core.crypto import encrypt_symmetric
    path = tmp_path / "looks-like-a-document.pdf"
    path.write_bytes(encrypt_symmetric(b"payload", "pw"))
    assert app._tab_for_file(path) == "decrypt"


# ---------------------------------------------------------------------------
# SettingsView: the test-certificate generator
# ---------------------------------------------------------------------------

def _labels_in(widget) -> list[str]:
    """Every button label reachable under `widget`."""
    found = []
    if isinstance(widget, Gtk.Button):
        with suppress(Exception):
            if widget.get_label():
                found.append(widget.get_label())
    if isinstance(widget, Gtk.Container):
        for child in widget.get_children():
            found.extend(_labels_in(child))
    return found


def test_the_file_source_offers_to_generate_a_credential(window):
    """Without a card or a .p12 the signing half of Sigillum is unreachable."""
    view = app.SettingsView(window)
    labels = _labels_in(view)
    assert any("test certificate" in lbl.lower() for lbl in labels), (
        f"nessun bottone per generare una credenziale di prova: {labels}"
    )


def test_the_generator_button_does_not_promise_a_real_certificate(window):
    """Wording is the mitigation here, so it is worth a test of its own.

    What the button makes cannot be qualified. A label reading "generate a
    certificate" would invite exactly the misunderstanding the feature has
    to avoid, so the word "test" has to survive future edits.
    """
    view = app.SettingsView(window)
    generator = [lbl for lbl in _labels_in(view) if "certificate" in lbl.lower()]
    assert generator, "il bottone è sparito"
    for label in generator:
        assert "test" in label.lower(), (
            f"il bottone non dice che è una prova: {label!r}"
        )


def test_generating_writes_both_files_and_selects_the_certificate(
    window, no_dialogs, tmp_path,
):
    """Drive the working half of the generator, past the modal dialogs.

    What matters is that the two files appear and the chooser ends up
    pointing at the .p12 — without that last step the user generates a
    credential and the view still shows nothing selected.
    """
    view = app.SettingsView(window)
    view._generate_test_credential_into(tmp_path, "prova")

    p12 = tmp_path / "sigillum-test.p12"
    ca = tmp_path / "sigillum-test-ca.pem"
    assert p12.exists(), "nessun PKCS#12 scritto"
    assert ca.exists(), "la CA non è stata salvata a fianco"
    assert view._cert_chooser.get_filename() == str(p12)
    assert no_dialogs["infos"], "l'utente non è stato informato di dove sono i file"
    assert str(ca) in no_dialogs["infos"][0], (
        "il messaggio non dice dove trovare la CA, che è ciò che serve "
        "per arrivare a un verdetto attendibile"
    )


def test_generating_without_a_password_refuses_and_says_why(
    window, no_dialogs, tmp_path,
):
    """A PKCS#12 with no password would leave the private key unprotected."""
    view = app.SettingsView(window)
    view._generate_test_credential_into(tmp_path, "")

    assert not list(tmp_path.iterdir()), "ha scritto comunque qualcosa"
    assert no_dialogs["errors"], "rifiutato senza dire niente all'utente"
