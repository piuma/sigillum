# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Is the installed Sigillum older than the latest published release?

Three decisions shape this module.

**It asks GitHub, not PyPI.** ``releases/latest`` ignores drafts and
prereleases, so it flips exactly when the maintainer publishes the draft that
the release workflow prepared — the moment the .rpm/.deb assets become
downloadable. PyPI publishes earlier, on the tag push, so a PyPI-based check
would send people to a release page that has nothing on it yet.

**It does not care how Sigillum was installed.** The check answers one
question — is there a newer release? — and points at the release page, which
is where every channel's answer begins anyway: the tarball, the .rpm, the
.deb and the notes are all there. Guessing the install method to print a
tailored command meant maintaining a pile of path heuristics that could only
ever be wrong in a way the user would notice, in exchange for saving them a
click.

**It sends nothing about the user.** No identifier, and no version in the
User-Agent — GitHub only requires that the header exist. The request reveals
an IP address and a point in time, and nothing else. Usage statistics would
be a separate feature with its own consent, not a side effect of this one.

Failure is silent by construction: no network, a blocked proxy, a
rate-limited API or a malformed answer all mean "say nothing". A version
check must never produce an error in the way of someone signing a document.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

LATEST_RELEASE_API = "https://api.github.com/repos/piuma/sigillum/releases/latest"
RELEASES_PAGE = "https://github.com/piuma/sigillum/releases/latest"

#: Environment switch, mainly for packagers and site administrators who want
#: the check gone without patching the source. Any value but "" or "0" is on.
ENV_DISABLE = "SIGILLUM_NO_UPDATE_CHECK"

#: Never ask GitHub more than once per interval, however often Sigillum is
#: started. Unauthenticated API calls are capped at 60/hour per IP address,
#: which a daily check stays far below even behind a corporate NAT.
CHECK_INTERVAL = timedelta(hours=24)

#: Short on purpose: the GUI runs this at startup and nothing may hang on it.
HTTP_TIMEOUT = 5.0

_VERSION_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)$")


@dataclass(frozen=True)
class UpdateInfo:
    """What the check could determine. Never raises; may know nothing."""

    current: str
    #: Latest published release, or None when it could not be determined
    #: (offline, disabled, rate-limited, unparsable tag).
    latest: str | None = None
    #: The check is switched off, so no request was made.
    disabled: bool = False
    #: The answer comes from the on-disk cache; no request was made.
    from_cache: bool = False

    @property
    def outdated(self) -> bool:
        """True only when a newer release is known to exist.

        Deliberately asymmetric: unknown, unparsable and "we are ahead of
        the latest release" (a checkout between releases) all answer False,
        so the user is never nagged on a guess.
        """
        return bool(self.latest) and is_newer(self.latest, self.current)


def parse_version(text: str) -> tuple[int, int, int] | None:
    """Parse ``0.2.3`` or ``v0.2.3`` into a comparable tuple.

    Anything else — a date-based tag, a suffix, an empty string — returns
    None, which the callers treat as "don't say anything". Being wrong in
    that direction costs a missed notification; being wrong in the other
    costs a false alarm on a tool people trust to sign documents.
    """
    found = _VERSION_RE.fullmatch((text or "").strip())
    if not found:
        return None
    return (int(found.group(1)), int(found.group(2)), int(found.group(3)))


def is_newer(candidate: str, current: str) -> bool:
    """True when *candidate* is a strictly newer version than *current*."""
    new = parse_version(candidate)
    old = parse_version(current)
    if new is None or old is None:
        return False
    return new > old


def checks_enabled(settings=None) -> bool:
    """Whether an automatic check may contact the network.

    The environment switch wins — that is what it is for — and the user's
    preference decides the rest. "auto" is the default and means on: it is
    kept as a distinct value only because settings.json files written by
    earlier versions hold it.
    """
    env = os.environ.get(ENV_DISABLE, "").strip()
    if env and env != "0":
        return False
    preference = (getattr(settings, "update_check", "auto") or "auto").lower()
    return preference != "off"


def cache_path() -> Path:
    """Where the last answer is remembered (honors $XDG_CACHE_HOME).

    Deliberately not settings.json: that file holds the TSA password, is
    written atomically at mode 0600, and already has a background writer
    doing load-modify-save. A second writer on a cadence of its own would
    be a way to lose a setting the user is saving at the same moment.
    """
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path(os.path.expanduser("~")) / ".cache"
    return base / "sigillum" / "update-check.json"


def _read_cache(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_cache(path: Path, data: dict) -> None:
    """Best effort: a cache that cannot be written only costs extra requests."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def _parse_moment(text) -> datetime | None:
    if not isinstance(text, str) or not text:
        return None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def fetch_latest_release(timeout: float = HTTP_TIMEOUT, etag: str = "") -> tuple[str | None, str]:
    """Ask GitHub for the latest published release.

    Returns ``(version, etag)``. A version of None means "could not tell",
    including the 304 answer to a conditional request, where the caller
    already holds the value in its cache. Every failure mode lands here.
    """
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        # GitHub requires a User-Agent; it does not require it to say
        # anything about who is asking, so it does not.
        "User-Agent": "sigillum",
    }
    if etag:
        headers["If-None-Match"] = etag
    try:
        import requests

        response = requests.get(LATEST_RELEASE_API, headers=headers, timeout=timeout)
        if response.status_code == 304:
            return None, etag
        if response.status_code != 200:
            return None, ""
        tag = response.json().get("tag_name")
    except Exception:  # noqa: BLE001 — offline, proxy, rate limit, bad JSON
        return None, ""
    if not isinstance(tag, str) or parse_version(tag) is None:
        return None, ""
    return tag.lstrip("v"), response.headers.get("ETag", "")


def check(
    *,
    force: bool = False,
    network: bool = True,
    settings=None,
    timeout: float = HTTP_TIMEOUT,
    cache: Path | None = None,
    now: datetime | None = None,
) -> UpdateInfo:
    """Return what is known about newer releases, without ever raising.

    *force* is for the two places where the user asked in so many words —
    ``sigillum version --check`` and the button in Settings — and skips the
    once-a-day throttle. It does not override the off switch: a check that
    has been turned off stays off, and says so through ``disabled`` rather
    than pretending the network failed.

    *network* False answers from the cache alone and never opens a
    connection, which is what a plain ``sigillum version`` does: printing a
    version is not a reason to contact anyone.
    """
    from .. import __version__

    cache_file = cache or cache_path()
    moment = now or datetime.now(UTC)

    if not checks_enabled(settings):
        return UpdateInfo(current=__version__, disabled=True)

    stored = _read_cache(cache_file)
    known = stored.get("latest") if isinstance(stored.get("latest"), str) else None
    last = _parse_moment(stored.get("last_check"))
    etag = stored.get("etag") if isinstance(stored.get("etag"), str) else ""

    fresh = last is not None and moment - last < CHECK_INTERVAL
    if not network or (fresh and not force):
        return UpdateInfo(current=__version__, latest=known, from_cache=True)

    latest, new_etag = fetch_latest_release(timeout=timeout, etag=etag)
    if latest is None:
        # Nothing new learned. Record the attempt anyway when the server
        # confirmed the cached answer (304), so a conditional request does
        # not repeat on every start; a real failure is not recorded, so the
        # next run retries rather than staying quiet for a day.
        if new_etag:
            _write_cache(
                cache_file,
                {"last_check": moment.isoformat(), "latest": known, "etag": new_etag},
            )
        return UpdateInfo(current=__version__, latest=known, from_cache=True)

    _write_cache(
        cache_file,
        {"last_check": moment.isoformat(), "latest": latest, "etag": new_etag},
    )
    return UpdateInfo(current=__version__, latest=latest)
