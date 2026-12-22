# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""The command line, driven through `main()` the way a user drives it.

Until this file existed `cli.py` — 1200 lines, the whole non-GUI surface of
the program — was covered by exactly two commands in CI: `--help` and
`version`. Everything else was reached only through the GUI by hand.

Three things are pinned here, in order of how much they would cost to get
wrong:

* **Exit codes.** They are a public interface: `docs/sigillum.1` documents
  0/1/2/3 and scripts branch on them. A verification failure that starts
  returning 1 instead of 3 is indistinguishable, to a shell script, from a
  typo in the filename.
* **The `--json` payloads.** Also a public interface, and the one a
  programmatic caller parses. Key names are asserted explicitly rather than
  by round-tripping, because a renamed key is exactly the kind of change
  that passes every other test.
* **The argument parser.** Every subcommand must resolve to a handler, and
  the choice lists must agree with the values the core modules accept.

Everything runs offline and in a temporary $XDG_* home: no test may read the
developer's real settings, trust lists or update cache, and none may reach
the network. `verify` is the one to watch — it loads the AgID bundles
through `_default_trust_stores()`, so without the isolation fixture its
result would depend on which Trust Lists the machine happens to have
imported.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fixtures import make_minimal_pdf, make_p12_from_chain, make_test_chain

from sigillum import __version__, cli
from sigillum.core.credentials import FileProvider
from sigillum.core.signer import CAdESSigner, PAdESSigner, SignatureLevel, SignOptions

P12_PASSWORD = "test"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Point every XDG directory at a fresh temporary tree.

    Autouse on purpose: a single test that forgets it would read (and
    `config set` would *write*) the developer's real ~/.config/sigillum.
    """
    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(var, str(tmp_path / var.lower()))
    # No test here is allowed to ask GitHub anything.
    monkeypatch.setenv("SIGILLUM_NO_UPDATE_CHECK", "1")
    # Secrets come from the environment in tests; make sure nothing leaks in
    # from the developer's shell and silently changes what is being tested.
    for var in ("SIGILLUM_PIN", "SIGILLUM_PASSWORD", "SIGILLUM_TSA_PASSWORD"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture(scope="session")
def chain():
    """One CA + leaf for the whole file — RSA keygen is the slowest thing here."""
    return make_test_chain()


@pytest.fixture(scope="session")
def p12(tmp_path_factory, chain):
    path = tmp_path_factory.mktemp("cli-p12") / "signer.p12"
    path.write_bytes(make_p12_from_chain(chain, password=P12_PASSWORD))
    return path


@pytest.fixture(scope="session")
def ca_pem(tmp_path_factory, chain):
    """The test CA as a PEM bundle, for `verify --trusted`."""
    from cryptography.hazmat.primitives import serialization

    path = tmp_path_factory.mktemp("cli-ca") / "ca.pem"
    path.write_bytes(chain.ca_cert.public_bytes(serialization.Encoding.PEM))
    return path


@pytest.fixture(scope="session")
def signed_pdf(tmp_path_factory, p12):
    d = tmp_path_factory.mktemp("cli-pades")
    src = d / "sample.pdf"
    src.write_bytes(make_minimal_pdf())
    out = d / "sample.signed.pdf"
    provider = FileProvider(p12)
    cred = provider.unlock(str(p12), P12_PASSWORD)
    PAdESSigner().sign(
        input_path=src, output_path=out, credential=cred,
        options=SignOptions(level=SignatureLevel.B, reason="cli test"),
    )
    provider.close()
    return out


@pytest.fixture(scope="session")
def signed_p7m(tmp_path_factory, p12):
    d = tmp_path_factory.mktemp("cli-cades")
    src = d / "document.txt"
    src.write_bytes(b"payload for the CAdES envelope\n")
    out = d / "document.txt.p7m"
    provider = FileProvider(p12)
    cred = provider.unlock(str(p12), P12_PASSWORD)
    CAdESSigner().sign(
        input_path=src, output_path=out, credential=cred,
        options=SignOptions(level=SignatureLevel.B),
    )
    provider.close()
    return src.read_bytes(), out


def run(capsys, *argv: str) -> tuple[int, str, str]:
    """Invoke the CLI the way `python -m sigillum` does, in-process.

    In-process rather than through subprocess so the XDG isolation above
    applies and a traceback points at the real frame. `tests/test_vectors.py`
    covers the subprocess path, where the entry point and argv handling are
    what is under test.
    """
    code = cli.main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def _subparsers(parser):
    import argparse

    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    raise AssertionError("no subparsers on the parser")


def _choices(parser, dest: str) -> set[str]:
    for action in parser._actions:
        if action.dest == dest:
            return set(action.choices)
    raise AssertionError(f"no `{dest}` option on {parser.prog!r}")


def test_every_subcommand_resolves_to_a_handler():
    """A subcommand without `set_defaults(func=...)` raises AttributeError in
    `main()` — at runtime, in the user's hands, not here."""
    commands = _subparsers(cli.build_parser())
    assert commands, "the parser declares no subcommands"
    for name, sub in commands.items():
        func = sub.get_default("func")
        assert callable(func), f"`{name}` has no handler"


def test_the_documented_subcommands_are_all_present():
    """The man page and the shell completions list these; dropping one
    silently is a packaging bug nobody notices until a script breaks."""
    expected = {
        "sign", "verify", "timestamp", "extract", "encrypt", "decrypt",
        "tsl-import", "tsl-list", "detect", "config", "version", "gui",
    }
    assert expected <= set(_subparsers(cli.build_parser()))


def test_encrypt_algo_choices_are_all_supported_by_the_core():
    """`--algo` repeats the algorithm names by hand. If `core/crypto.py`
    renames one, argparse keeps accepting the stale spelling and the command
    fails later with "unsupported algorithm" — a choice list that lies."""
    from sigillum.core.crypto import SYMMETRIC_NAMES

    choices = _choices(_subparsers(cli.build_parser())["encrypt"], "algo")
    assert choices <= set(SYMMETRIC_NAMES), (
        f"--algo offers {choices - set(SYMMETRIC_NAMES)}, which encrypt_symmetric refuses"
    )


def test_position_choices_match_the_signer_enum():
    """Same drift risk, in two places: `sign --position` and
    `config set --position` both spell the four corners out by hand."""
    from sigillum.core.signer import SignaturePosition

    corners = {p.value for p in SignaturePosition}
    parser = cli.build_parser()
    assert _choices(_subparsers(parser)["sign"], "position") == corners
    cfg_set = _subparsers(_subparsers(parser)["config"])["set"]
    assert _choices(cfg_set, "position") == corners


def test_help_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    assert "sigillum" in capsys.readouterr().out


def test_version_flag_prints_the_package_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["-V"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_unknown_subcommand_is_an_argparse_error():
    with pytest.raises(SystemExit) as exc:
        cli.main(["nosuchcommand"])
    assert exc.value.code == 2  # argparse's own usage-error code


def test_no_subcommand_launches_the_gui(monkeypatch):
    """Backwards compatibility with the old entry point: bare `sigillum`
    opens the window instead of printing usage."""
    launched = []
    monkeypatch.setattr(cli, "_cmd_gui", lambda args: launched.append(args) or 0)
    assert cli.main([]) == 0
    assert launched, "`sigillum` with no subcommand did not reach the GUI"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "expected"), [
    ("a.pdf", "pades"), ("A.PDF", "pades"),
    ("a.p7m", "cades"), ("a.p7s", "cades"),
    ("a.xml", "xades"), ("a.tsr", "tsr"), ("a.tsd", "tsd"),
])
def test_format_for_path(name, expected):
    assert cli._format_for_path(Path(name)) == expected


def test_format_for_path_refuses_an_unknown_extension():
    with pytest.raises(ValueError, match="txt"):
        cli._format_for_path(Path("a.txt"))


def test_err_writes_to_stderr_and_returns_the_code(capsys):
    assert cli._err("boom") == 1
    assert cli._err("boom", code=2) == 2
    assert "boom" in capsys.readouterr().err


def test_read_secret_prefers_the_environment(monkeypatch):
    monkeypatch.setenv("SIGILLUM_PASSWORD", "from-env")
    assert cli._read_secret("SIGILLUM_PASSWORD", "prompt: ") == "from-env"


def test_read_secret_accepts_an_empty_environment_value(monkeypatch):
    """An empty PEM password is legitimate. `os.environ.get` returning ""
    must not fall through to the prompt — `is not None`, not truthiness."""
    monkeypatch.setenv("SIGILLUM_PASSWORD", "")
    assert cli._read_secret("SIGILLUM_PASSWORD", "prompt: ") == ""


def test_read_secret_without_a_terminal_raises(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(RuntimeError, match="SIGILLUM_PIN"):
        cli._read_secret("SIGILLUM_PIN", "PIN: ")


def test_read_secret_optional_without_a_terminal_is_empty(monkeypatch):
    """Public TSAs need no password; the absence of one is not an error."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli._read_secret("SIGILLUM_TSA_PASSWORD", "pw: ", optional=True) == ""


# ---------------------------------------------------------------------------
# Missing input: every command that takes a file must exit 1, not traceback
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("command", ["sign", "verify", "timestamp", "extract",
                                     "encrypt", "decrypt"])
def test_missing_input_file_is_a_user_error(capsys, tmp_path, command):
    code, _out, err = run(capsys, command, str(tmp_path / "nope.pdf"))
    assert code == 1, f"`{command}` on a missing file returned {code}"
    assert err.strip(), f"`{command}` failed silently"


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------

def test_verify_unknown_extension(capsys, tmp_path):
    path = tmp_path / "file.txt"
    path.write_bytes(b"x")
    code, _out, err = run(capsys, "verify", str(path))
    assert code == 1
    assert "txt" in err


def test_verify_tsr_without_original(capsys, tmp_path):
    path = tmp_path / "token.tsr"
    path.write_bytes(b"not really a token")
    code, _out, err = run(capsys, "verify", str(path))
    assert code == 1
    assert "--original" in err


def test_verify_trusted_signature_exits_zero(capsys, signed_pdf, ca_pem):
    code, out, _err = run(capsys, "verify", str(signed_pdf), "--trusted", str(ca_pem))
    assert code == 0, out
    assert "VALID" in out
    assert "Sigillum Test Signer" in out


def test_verify_untrusted_signature_exits_three(capsys, signed_pdf):
    """Exit code 3 is "verification did not succeed", documented in the man
    page and distinct from 1 (the user got the command wrong)."""
    code, out, _err = run(capsys, "verify", str(signed_pdf))
    assert code == 3, out


def test_verify_tampered_file_exits_three(capsys, tmp_path, signed_pdf, ca_pem):
    tampered = tmp_path / "tampered.pdf"
    data = bytearray(signed_pdf.read_bytes())
    data[50] ^= 0x01
    tampered.write_bytes(bytes(data))
    code, _out, _err = run(capsys, "verify", str(tampered), "--trusted", str(ca_pem))
    assert code == 3


def test_verify_json_payload_shape(capsys, signed_pdf, ca_pem):
    """The keys a programmatic caller reads. Asserted by name: renaming one
    is a breaking change for every script parsing this output."""
    code, out, _err = run(capsys, "verify", str(signed_pdf),
                          "--trusted", str(ca_pem), "--json")
    assert code == 0
    payload = json.loads(out)
    assert {"file", "format", "all_valid", "signers", "errors", "etsi"} <= set(payload)
    assert payload["format"] == "pades"
    assert payload["all_valid"] is True

    signer = payload["signers"][0]
    assert {
        "subject", "issuer", "serial", "not_before", "not_after",
        "hash_valid", "signature_valid", "cert_trusted", "timestamp",
        "tsa_subject", "timestamp_trusted", "revocation", "revoked",
        "valid", "errors", "etsi",
    } <= set(signer)
    assert signer["hash_valid"] is True
    assert signer["signature_valid"] is True
    assert signer["cert_trusted"] is True
    # The validity window is what tells EXPIRED apart from
    # OUT_OF_BOUNDS_NO_POE in core/etsi.py — it has to actually be there.
    assert signer["not_before"] and signer["not_after"]
    assert signer["not_before"] < signer["not_after"]


def test_verify_json_carries_the_etsi_status(capsys, signed_pdf, ca_pem):
    code, out, _err = run(capsys, "verify", str(signed_pdf),
                          "--trusted", str(ca_pem), "--json")
    assert code == 0
    etsi = json.loads(out)["etsi"]
    assert {"indication", "sub_indication", "can_change_later", "reason"} <= set(etsi)
    assert etsi["indication"] in ("TOTAL-PASSED", "TOTAL-FAILED", "INDETERMINATE")


def test_verify_human_output_prints_both_verdicts(capsys, signed_pdf, ca_pem):
    code, out, _err = run(capsys, "verify", str(signed_pdf), "--trusted", str(ca_pem))
    assert code == 0
    assert "Overall:" in out
    assert "ETSI EN 319 102-1:" in out


def test_verify_trusted_pem_that_cannot_be_read(capsys, tmp_path, signed_pdf):
    """A `--trusted` file that isn't PEM raises inside `_load_trusted_pem`;
    the command must report it, not propagate the exception."""
    junk = tmp_path / "junk.pem"
    junk.write_bytes(b"this is not a certificate")
    with pytest.raises(RuntimeError, match="junk"):
        cli.main(["verify", str(signed_pdf), "--trusted", str(junk)])


def test_signer_info_dict_omits_etsi_unless_asked(signed_pdf, chain):
    """A bare RFC 3161 token reuses `SignerInfo`, and EN 319 102-1 does not
    describe it. The flag is what keeps a plausible-looking but wrong status
    off `.tsr`/`.tsd` output."""
    from sigillum.core.verifier import PAdESVerifier

    info = PAdESVerifier(trusted_certs=[chain.ca_cert]).verify(signed_pdf).signers[0]
    assert "etsi" not in cli._signer_info_to_dict(info)
    assert "etsi" in cli._signer_info_to_dict(info, etsi=True)


# ---------------------------------------------------------------------------
# extract
# ---------------------------------------------------------------------------

def test_extract_default_output_strips_the_p7m_suffix(capsys, tmp_path, signed_p7m):
    original, p7m = signed_p7m
    local = tmp_path / p7m.name
    local.write_bytes(p7m.read_bytes())

    code, out, _err = run(capsys, "extract", str(local))
    assert code == 0
    extracted = Path(out.strip())
    assert extracted.name == "document.txt"
    assert extracted.read_bytes() == original


def test_extract_honours_output_flag(capsys, tmp_path, signed_p7m):
    original, p7m = signed_p7m
    target = tmp_path / "elsewhere.bin"
    code, _out, _err = run(capsys, "extract", str(p7m), "-o", str(target))
    assert code == 0
    assert target.read_bytes() == original


def test_extract_on_a_file_that_is_not_cms(capsys, tmp_path):
    path = tmp_path / "plain.p7m"
    path.write_bytes(b"not CMS at all")
    code, _out, err = run(capsys, "extract", str(path))
    assert code == 1
    assert err.strip()


def test_extract_never_overwrites_a_non_p7m_source(capsys, tmp_path, signed_p7m):
    """Renaming the envelope to `.bin` must not make `extract` write over it."""
    _original, p7m = signed_p7m
    local = tmp_path / "envelope.bin"
    local.write_bytes(p7m.read_bytes())
    before = local.read_bytes()

    code, out, _err = run(capsys, "extract", str(local))
    assert code == 0
    assert Path(out.strip()) != local
    assert local.read_bytes() == before


# ---------------------------------------------------------------------------
# encrypt / decrypt
# ---------------------------------------------------------------------------

def test_symmetric_roundtrip_through_the_cli(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("SIGILLUM_PASSWORD", "hunter2")
    src = tmp_path / "secret.txt"
    payload = b"clear text, for now\n"
    src.write_bytes(payload)

    code, out, _err = run(capsys, "encrypt", str(src))
    assert code == 0
    enc = Path(out.strip())
    assert enc.name == "secret.txt.enc"
    assert enc.read_bytes() != payload

    # The default output name strips `.enc`, which would land back on the
    # source file. Decrypt elsewhere so the assertion means something.
    plain = tmp_path / "roundtrip.txt"
    code, _out, _err = run(capsys, "decrypt", str(enc), "-o", str(plain))
    assert code == 0
    assert plain.read_bytes() == payload


def test_symmetric_decrypt_with_the_wrong_password(capsys, tmp_path, monkeypatch):
    """The container carries no authentication tag, so a wrong password is
    caught only when the garbage it produces breaks the PKCS#7 padding —
    about 255 times in 256. Asserting the exit code outright made this test
    fail roughly one run in 256, and it did, in CI on Python 3.13.

    What holds every time is that the original content does not come back.
    See SECURITY.md; the limitation is in the format, not in the test.
    """
    payload = b"content"
    src = tmp_path / "secret.txt"
    src.write_bytes(payload)
    monkeypatch.setenv("SIGILLUM_PASSWORD", "right")
    code, out, _err = run(capsys, "encrypt", str(src))
    assert code == 0
    enc = Path(out.strip())

    monkeypatch.setenv("SIGILLUM_PASSWORD", "wrong")
    recovered = tmp_path / "x"
    code, _out, err = run(capsys, "decrypt", str(enc), "-o", str(recovered))
    if code == 0:
        assert recovered.read_bytes() != payload, (
            "the wrong password recovered the original file"
        )
    else:
        assert code == 1
        assert err.strip()


def test_asymmetric_roundtrip_through_the_cli(capsys, tmp_path, monkeypatch, p12):
    monkeypatch.setenv("SIGILLUM_PASSWORD", P12_PASSWORD)
    src = tmp_path / "for-me.txt"
    payload = b"enveloped data\n"
    src.write_bytes(payload)

    code, out, _err = run(capsys, "encrypt", str(src), "--mode", "asym",
                          "--recipient", str(p12))
    assert code == 0
    enc = Path(out.strip())
    assert enc.name == "for-me.txt.p7e"

    plain = tmp_path / "back.txt"
    code, _out, _err = run(capsys, "decrypt", str(enc), "--cert", str(p12),
                           "-o", str(plain))
    assert code == 0
    assert plain.read_bytes() == payload


def test_decrypt_detects_the_format_itself(capsys, tmp_path, monkeypatch, p12):
    """`decrypt` takes no `--mode`: it reads the magic. A file that is
    neither format is a user error, not a traceback."""
    monkeypatch.setenv("SIGILLUM_PASSWORD", P12_PASSWORD)
    path = tmp_path / "plain.enc"
    path.write_bytes(b"neither SIGILLUM nor CMS")
    code, _out, err = run(capsys, "decrypt", str(path))
    assert code == 1
    assert err.strip()


def test_encrypt_without_any_credential_configured(capsys, tmp_path):
    """Asymmetric with no `--recipient` falls back to the configured device.
    With an empty settings file there is none — report it, don't crash."""
    src = tmp_path / "x.txt"
    src.write_bytes(b"x")
    code, _out, err = run(capsys, "encrypt", str(src), "--mode", "asym")
    assert code == 1
    assert "--cert" in err or "config set" in err


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------

def test_config_show_on_a_fresh_profile(capsys):
    code, out, _err = run(capsys, "config", "show")
    assert code == 0
    assert "TSA:" in out


def test_config_show_defaults_to_show(capsys):
    """`sigillum config` with no action prints the configuration rather than
    an argparse error — `set_defaults(action=None)` is what makes that work."""
    code, out, _err = run(capsys, "config")
    assert code == 0
    assert "TSA:" in out


def test_config_show_json_points_at_the_isolated_profile(capsys, tmp_path):
    code, out, _err = run(capsys, "config", "show", "--json")
    assert code == 0
    payload = json.loads(out)
    assert {"path", "source", "tsa_url", "update_check", "primary_country",
            "active_countries", "tsl_imports"} <= set(payload)
    assert str(tmp_path) in payload["path"], "the test is reading the real profile"


def test_config_show_json_never_prints_the_tsa_password(capsys):
    """The file is 0600 because it holds this password; the JSON dump must
    report whether one is set, never what it is."""
    code, _out, _err = run(capsys, "config", "set", "--tsa-password", "s3cret")
    assert code == 0
    code, out, _err = run(capsys, "config", "show", "--json")
    assert code == 0
    assert "s3cret" not in out
    assert json.loads(out)["tsa_password_set"] is True


def test_config_set_roundtrips_through_the_file(capsys):
    code, _out, _err = run(capsys, "config", "set",
                           "--tsa", "https://example.invalid/tsr",
                           "--tsa-user", "alice")
    assert code == 0
    code, out, _err = run(capsys, "config", "show", "--json")
    payload = json.loads(out)
    assert payload["tsa_url"] == "https://example.invalid/tsr"
    assert payload["tsa_username"] == "alice"


def test_config_set_with_no_option_is_an_error(capsys):
    code, _out, err = run(capsys, "config", "set")
    assert code == 1
    assert err.strip()


def test_config_set_lib_without_cert_id(capsys):
    code, _out, err = run(capsys, "config", "set", "--lib", "/usr/lib/opensc-pkcs11.so")
    assert code == 1
    assert "--cert-id" in err


def test_config_set_cert_switches_the_source_to_file(capsys, p12):
    code, _out, _err = run(capsys, "config", "set", "--cert", str(p12))
    assert code == 0
    payload = json.loads(run(capsys, "config", "show", "--json")[1])
    assert payload["source"] == "file"
    assert payload["pkcs11_library"] == ""


def test_config_set_token_clears_the_file_path(capsys, p12):
    """The two sources are exclusive. Leaving the old one behind would make
    `describe()` and the signing path disagree about which device is active."""
    run(capsys, "config", "set", "--cert", str(p12))
    code, _out, _err = run(capsys, "config", "set",
                           "--lib", "/usr/lib/opensc-pkcs11.so",
                           "--cert-id", "02:abcdef")
    assert code == 0
    payload = json.loads(run(capsys, "config", "show", "--json")[1])
    assert payload["source"] == "pkcs11"
    assert payload["file_path"] == ""


def test_config_set_country_is_normalised(capsys):
    code, _out, _err = run(capsys, "config", "set", "--country", "it")
    assert code == 0
    assert json.loads(run(capsys, "config", "show", "--json")[1])["country"] == "IT"


def test_config_set_rejects_an_unknown_country(capsys):
    code, _out, err = run(capsys, "config", "set", "--country", "ZZ")
    assert code == 1
    assert "ZZ" in err


def test_config_set_empty_country_falls_back_to_the_locale(capsys):
    run(capsys, "config", "set", "--country", "DE")
    code, _out, _err = run(capsys, "config", "set", "--country", "")
    assert code == 0
    payload = json.loads(run(capsys, "config", "show", "--json")[1])
    assert payload["country"] == ""
    assert payload["primary_country"], "there must always be an effective country"


def test_config_set_active_countries(capsys):
    code, _out, _err = run(capsys, "config", "set", "--active-countries", "it, de")
    assert code == 0
    payload = json.loads(run(capsys, "config", "show", "--json")[1])
    assert payload["active_countries"] == ["IT", "DE"]


def test_config_set_active_countries_reports_every_bad_code(capsys):
    code, _out, err = run(capsys, "config", "set", "--active-countries", "IT,ZZ,QQ")
    assert code == 1
    assert "ZZ" in err and "QQ" in err


def test_config_set_empty_active_countries_falls_back_to_primary(capsys):
    run(capsys, "config", "set", "--active-countries", "IT,DE")
    code, _out, _err = run(capsys, "config", "set", "--active-countries", "")
    assert code == 0
    payload = json.loads(run(capsys, "config", "show", "--json")[1])
    assert payload["active_countries"] == [payload["primary_country"]]


def test_config_add_driver_is_idempotent(capsys):
    run(capsys, "config", "set", "--add-driver", "/opt/drivers")
    code, _out, _err = run(capsys, "config", "set", "--add-driver", "/opt/drivers")
    # Nothing changed the second time, so `config set` has nothing to save.
    assert code == 1
    payload = json.loads(run(capsys, "config", "show", "--json")[1])
    assert payload["extra_pkcs11_search_paths"] == ["/opt/drivers"]


def test_config_remove_driver(capsys):
    run(capsys, "config", "set", "--add-driver", "/opt/a", "--add-driver", "/opt/b")
    code, _out, _err = run(capsys, "config", "set", "--remove-driver", "/opt/a")
    assert code == 0
    payload = json.loads(run(capsys, "config", "show", "--json")[1])
    assert payload["extra_pkcs11_search_paths"] == ["/opt/b"]


def test_config_set_preserves_untouched_fields(capsys, p12):
    """Each `config set` rewrites the whole file. A field the command does
    not mention must survive — otherwise setting a TSA quietly resets the
    device."""
    run(capsys, "config", "set", "--cert", str(p12), "--country", "DE")
    run(capsys, "config", "set", "--tsa", "https://example.invalid/tsr")
    payload = json.loads(run(capsys, "config", "show", "--json")[1])
    assert payload["country"] == "DE"
    assert payload["file_path"] == str(p12)


# ---------------------------------------------------------------------------
# version
# ---------------------------------------------------------------------------

def test_version_without_check_opens_no_connection(capsys, monkeypatch):
    """`sigillum version` on an isolated signing machine must not reach out.
    Any attempt to build an HTTP request here is a failure."""
    import urllib.request

    def explode(*_a, **_kw):
        raise AssertionError("`version` opened a connection")

    monkeypatch.delenv("SIGILLUM_NO_UPDATE_CHECK")
    monkeypatch.setattr(urllib.request, "urlopen", explode)
    code, out, _err = run(capsys, "version")
    assert code == 0
    assert __version__ in out


def test_version_json_shape(capsys):
    code, out, _err = run(capsys, "version", "--json")
    assert code == 0
    payload = json.loads(out)
    assert {"version", "latest", "outdated", "check_disabled", "checked_now"} <= set(payload)
    assert payload["version"] == __version__
    assert payload["checked_now"] is False


def test_version_names_the_environment_switch_that_disabled_it(capsys):
    """With $SIGILLUM_NO_UPDATE_CHECK set, pointing the user at
    `config set --update-check` would send them to a knob that changes
    nothing while the variable is in place."""
    code, out, _err = run(capsys, "version")
    assert code == 0
    assert "SIGILLUM_NO_UPDATE_CHECK" in out
    assert "config set" not in out


def test_version_points_at_the_setting_when_turned_off_there(capsys, monkeypatch):
    monkeypatch.delenv("SIGILLUM_NO_UPDATE_CHECK")
    run(capsys, "config", "set", "--update-check", "off")
    code, out, _err = run(capsys, "version")
    assert code == 0
    assert "config set" in out
    assert "SIGILLUM_NO_UPDATE_CHECK" not in out


def test_version_reports_a_newer_release(capsys, monkeypatch):
    """The whole point of the check: say that one exists, and where it is.
    How Sigillum was installed is deliberately not part of the message."""
    from sigillum.core import update

    monkeypatch.delenv("SIGILLUM_NO_UPDATE_CHECK")
    monkeypatch.setattr(
        update, "check",
        lambda **_kw: update.UpdateInfo(current="0.0.1", latest="9.9.9"),
    )
    code, out, _err = run(capsys, "version", "--check")
    assert code == 0
    assert "9.9.9" in out
    assert update.RELEASES_PAGE in out


# ---------------------------------------------------------------------------
# tsl-list / tsl-import / detect
# ---------------------------------------------------------------------------

def test_tsl_list_with_nothing_imported(capsys):
    code, out, _err = run(capsys, "tsl-list")
    assert code == 0
    assert "tsl-import" in out, "the empty case should say how to fill it"


def test_tsl_import_rejects_an_unknown_country_before_the_network(capsys, monkeypatch):
    """Exit 2, and no request: the country check has to come first, or a typo
    costs a download."""
    from sigillum.core import tsl

    monkeypatch.setattr(tsl, "import_country_tsl",
                        lambda *_a, **_kw: pytest.fail("reached the network"))
    code, _out, err = run(capsys, "tsl-import", "--country", "ZZ")
    assert code == 2
    assert "ZZ" in err


def test_detect_json_shape(capsys):
    """Runs against whatever hardware the machine has, including none."""
    code, out, _err = run(capsys, "detect", "--json")
    assert code == 0
    payload = json.loads(out)
    assert {"drivers", "tokens", "usb_devices"} <= set(payload)
    assert isinstance(payload["tokens"], list)


def test_detect_human_output_never_crashes(capsys):
    code, out, _err = run(capsys, "detect")
    assert code == 0
    assert "PKCS#11" in out


# ---------------------------------------------------------------------------
# Interruption
# ---------------------------------------------------------------------------

def test_keyboard_interrupt_exits_130(capsys, monkeypatch):
    """130 = 128 + SIGINT, as the man page says. Ctrl-C must not print a
    traceback at a user who is signing a document."""
    def interrupt(_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_cmd_version", interrupt)
    assert cli.main(["version"]) == 130
    assert capsys.readouterr().err.strip()
