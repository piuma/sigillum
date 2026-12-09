# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Tests for the "is this copy out of date?" check.

Nothing here touches the network: `fetch_latest_release` is replaced so the
whole decision path — throttle, cache, off switches — can be exercised
offline and deterministically.

The invariant worth protecting is asymmetry. Failing to notice a new release
costs a missed notification; announcing one that does not exist costs the
user's trust in a tool they use to sign documents. Every uncertain case must
therefore resolve to silence.

How Sigillum was installed is deliberately not part of any of this: the
check reports the new version and points at the release page, and that is
the whole of it.
"""
from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sigillum.core import update as upd
from sigillum.core.settings import Settings

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)


@pytest.fixture
def cache(tmp_path) -> Path:
    return tmp_path / "update-check.json"


@pytest.fixture(autouse=True)
def _no_env_switch(monkeypatch):
    """Keep a developer's own $SIGILLUM_NO_UPDATE_CHECK out of the tests."""
    monkeypatch.delenv(upd.ENV_DISABLE, raising=False)


def _answer(monkeypatch, version: str | None, etag: str = "", *, calls: list | None = None):
    """Replace the network call with a fixed answer."""
    def fake(timeout=upd.HTTP_TIMEOUT, etag_in=""):
        if calls is not None:
            calls.append(etag_in)
        return version, etag

    monkeypatch.setattr(
        upd, "fetch_latest_release",
        lambda timeout=upd.HTTP_TIMEOUT, etag="": fake(timeout, etag),
    )


# --- version comparison ----------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("0.2.3", (0, 2, 3)),
    ("v0.2.3", (0, 2, 3)),
    ("  v1.10.0  ", (1, 10, 0)),
    ("0.2", None),
    ("v0.2.3-rc1", None),
    ("2026-12-07", None),
    ("", None),
])
def test_parse_version(text, expected):
    assert upd.parse_version(text) == expected


@pytest.mark.parametrize("candidate,current,expected", [
    ("0.2.4", "0.2.3", True),
    ("0.3.0", "0.2.9", True),
    ("1.0.0", "0.9.9", True),
    ("0.2.3", "0.2.3", False),
    ("0.2.2", "0.2.3", False),      # older: never nag
    ("0.10.0", "0.9.0", True),      # numeric, not lexicographic
    ("garbage", "0.2.3", False),    # unparsable: never nag
    ("0.2.4", "garbage", False),
])
def test_is_newer(candidate, current, expected):
    assert upd.is_newer(candidate, current) is expected


def test_outdated_is_false_when_nothing_is_known():
    info = upd.UpdateInfo(current="0.2.3")
    assert info.latest is None
    assert info.outdated is False


def test_ahead_of_the_latest_release_is_not_outdated():
    """A checkout between releases must not be told to downgrade."""
    info = upd.UpdateInfo(current="0.3.0", latest="0.2.3")
    assert info.outdated is False


# --- the off switches ------------------------------------------------------

def test_env_switch_beats_an_explicit_on(monkeypatch):
    monkeypatch.setenv(upd.ENV_DISABLE, "1")
    assert upd.checks_enabled(Settings(update_check="on")) is False


@pytest.mark.parametrize("value", ["", "0"])
def test_env_switch_unset_or_zero_does_not_disable(monkeypatch, value):
    monkeypatch.setenv(upd.ENV_DISABLE, value)
    assert upd.checks_enabled(Settings(update_check="on")) is True


@pytest.mark.parametrize("preference,expected", [
    ("on", True),
    ("auto", True),    # the default, and the value older settings.json hold
    ("off", False),
])
def test_the_preference_decides(preference, expected):
    assert upd.checks_enabled(Settings(update_check=preference)) is expected


def test_no_settings_at_all_still_checks():
    """`checks_enabled` is reached with None from more than one place."""
    assert upd.checks_enabled(None) is True


def test_disabled_check_makes_no_request(monkeypatch, cache):
    called = []
    monkeypatch.setattr(
        upd, "fetch_latest_release",
        lambda **kw: called.append(kw) or ("9.9.9", ""),
    )
    info = upd.check(
        force=True, settings=Settings(update_check="off"), cache=cache, now=NOW,
    )
    assert called == []
    assert info.disabled is True
    assert info.latest is None
    assert not cache.exists()


# --- throttling and cache --------------------------------------------------

def test_first_check_queries_and_caches(monkeypatch, cache):
    _answer(monkeypatch, "0.2.4", etag='W/"abc"')
    info = upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)

    assert info.latest == "0.2.4"
    assert info.from_cache is False
    stored = json.loads(cache.read_text())
    assert stored["latest"] == "0.2.4"
    assert stored["etag"] == 'W/"abc"'
    assert stored["last_check"] == NOW.isoformat()


def test_second_check_within_the_interval_uses_the_cache(monkeypatch, cache):
    _answer(monkeypatch, "0.2.4", etag='W/"abc"')
    upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)

    called = []
    monkeypatch.setattr(
        upd, "fetch_latest_release",
        lambda **kw: called.append(kw) or (None, ""),
    )
    later = NOW + timedelta(hours=1)
    info = upd.check(settings=Settings(update_check="on"), cache=cache, now=later)

    assert called == [], "the throttle must keep us off the network"
    assert info.latest == "0.2.4"
    assert info.from_cache is True


def test_the_interval_expires(monkeypatch, cache):
    _answer(monkeypatch, "0.2.4")
    upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)

    _answer(monkeypatch, "0.2.5")
    later = NOW + upd.CHECK_INTERVAL + timedelta(seconds=1)
    info = upd.check(settings=Settings(update_check="on"), cache=cache, now=later)
    assert info.latest == "0.2.5"


def test_force_skips_the_throttle(monkeypatch, cache):
    _answer(monkeypatch, "0.2.4")
    upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)

    _answer(monkeypatch, "0.2.5")
    info = upd.check(
        force=True, settings=Settings(update_check="on"), cache=cache, now=NOW,
    )
    assert info.latest == "0.2.5"
    assert info.from_cache is False


def test_network_false_never_queries(monkeypatch, cache):
    """`sigillum version` without --check reads the cache and nothing else."""
    _answer(monkeypatch, "0.2.4")
    upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)

    called = []
    monkeypatch.setattr(
        upd, "fetch_latest_release",
        lambda **kw: called.append(kw) or ("9.9.9", ""),
    )
    much_later = NOW + timedelta(days=30)
    info = upd.check(
        network=False, settings=Settings(update_check="on"),
        cache=cache, now=much_later,
    )
    assert called == []
    assert info.latest == "0.2.4"
    assert info.from_cache is True


def test_conditional_request_sends_the_stored_etag(monkeypatch, cache):
    seen: list[str] = []
    _answer(monkeypatch, "0.2.4", etag='W/"abc"', calls=seen)
    upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)
    assert seen == [""]

    _answer(monkeypatch, None, etag='W/"abc"', calls=seen)
    later = NOW + upd.CHECK_INTERVAL + timedelta(seconds=1)
    info = upd.check(settings=Settings(update_check="on"), cache=cache, now=later)

    assert seen[1] == 'W/"abc"', "the second request must be conditional"
    # 304: the cached answer stands and the timestamp moves forward, so the
    # conditional request isn't repeated on every start.
    assert info.latest == "0.2.4"
    assert json.loads(cache.read_text())["last_check"] == later.isoformat()


# --- failure is always silent ---------------------------------------------

def test_a_failed_request_keeps_the_cached_answer_and_retries_next_time(
    monkeypatch, cache,
):
    _answer(monkeypatch, "0.2.4", etag='W/"abc"')
    upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)
    stale = NOW + upd.CHECK_INTERVAL + timedelta(seconds=1)

    # Network down: no etag comes back, so nothing is recorded...
    _answer(monkeypatch, None, etag="")
    info = upd.check(settings=Settings(update_check="on"), cache=cache, now=stale)
    assert info.latest == "0.2.4"
    assert json.loads(cache.read_text())["last_check"] == NOW.isoformat()

    # ...and the very next run tries again instead of waiting a day.
    seen: list[str] = []
    _answer(monkeypatch, "0.2.5", calls=seen)
    info = upd.check(
        settings=Settings(update_check="on"), cache=cache,
        now=stale + timedelta(seconds=1),
    )
    assert seen, "a failed attempt must not count as a check"
    assert info.latest == "0.2.5"


def test_a_corrupt_cache_is_ignored_not_fatal(monkeypatch, cache):
    cache.write_text("{not json at all")
    _answer(monkeypatch, "0.2.4")
    info = upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)
    assert info.latest == "0.2.4"


def test_an_unwritable_cache_does_not_break_the_check(monkeypatch, tmp_path):
    _answer(monkeypatch, "0.2.4")
    # A directory where the file should be: every write raises OSError.
    blocked = tmp_path / "update-check.json"
    blocked.mkdir()
    info = upd.check(settings=Settings(update_check="on"), cache=blocked, now=NOW)
    assert info.latest == "0.2.4"


def test_check_does_not_hide_a_programming_error(monkeypatch, cache):
    def boom(**kwargs):
        raise RuntimeError("DNS on fire")

    monkeypatch.setattr(upd, "fetch_latest_release", boom)
    with pytest.raises(RuntimeError):
        # The guarantee is documented on fetch_latest_release, which swallows
        # its own errors; check() deliberately does not hide a programming
        # error coming from somewhere else. The GUI worker catches this.
        upd.check(settings=Settings(update_check="on"), cache=cache, now=NOW)


def test_fetch_swallows_network_errors(monkeypatch):
    import requests

    def boom(*args, **kwargs):
        raise requests.exceptions.ConnectTimeout("no route to host")

    monkeypatch.setattr(requests, "get", boom)
    assert upd.fetch_latest_release(timeout=0.01) == (None, "")


def test_fetch_rejects_a_tag_it_cannot_parse(monkeypatch):
    import requests

    class FakeResponse:
        status_code = 200
        headers: ClassVar[dict] = {"ETag": 'W/"x"'}

        @staticmethod
        def json():
            return {"tag_name": "nightly-2026-12-07"}

    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse())
    assert upd.fetch_latest_release() == (None, "")


def test_fetch_sends_no_identifying_user_agent(monkeypatch):
    """The request must not carry the running version or anything personal."""
    import requests

    captured = {}

    class FakeResponse:
        status_code = 200
        headers: ClassVar[dict] = {}

        @staticmethod
        def json():
            return {"tag_name": "v0.2.4"}

    def capture(url, headers=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers or {}
        return FakeResponse()

    monkeypatch.setattr(requests, "get", capture)
    upd.fetch_latest_release()

    from sigillum import __version__

    agent = captured["headers"].get("User-Agent", "")
    assert agent == "sigillum"
    assert __version__ not in agent
    assert captured["url"] == upd.LATEST_RELEASE_API
    # No query string, no cookies, nothing appended to the URL.
    assert "?" not in captured["url"]


# --- the install method is not consulted -----------------------------------
#
# This used to be a whole section: path heuristics for a source checkout, a
# distro package, a venv, a --user install and a Flatpak sandbox, plus a
# per-channel upgrade command. All of it is gone on purpose. These two tests
# stand where it was, so a future "helpful" reintroduction has to delete an
# assertion rather than quietly add a guess.

def test_the_check_exposes_nothing_about_the_install_method():
    info = upd.UpdateInfo(current="0.2.3", latest="0.2.4")
    assert not hasattr(info, "channel")
    assert not hasattr(info, "channel_label")
    assert not hasattr(info, "upgrade_hint")


def test_the_module_points_at_the_release_page():
    """The one destination offered, whatever the install method."""
    assert upd.RELEASES_PAGE.startswith("https://github.com/piuma/sigillum/releases")
