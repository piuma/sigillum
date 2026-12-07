# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Is the installed Sigillum older than the latest published release?

Three decisions shape this module.

**It asks GitHub, not PyPI.** ``releases/latest`` ignores drafts and
prereleases, so it flips exactly when the maintainer publishes the draft that
the release workflow prepared — the moment the .rpm/.deb assets become
downloadable. PyPI publishes earlier, on the tag push, so a PyPI-based check
would send people to a release page that has nothing on it yet.

**It knows how Sigillum was installed**, because the way to update differs:
`pip install --upgrade` for one, `flatpak update` for another, and for the
.rpm and .deb — which no distribution ships yet, so they are downloaded from
the release page — the new package to fetch from there. Only a source
checkout stays quiet by default, because its version is normally ahead of
the latest release.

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
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from ..i18n import _


#: How Sigillum got onto this machine. Decides both the default for the
#: check and the advice given when an update exists.
Channel = Literal["flatpak", "system", "pip", "source", "unknown"]

LATEST_RELEASE_API = "https://api.github.com/repos/piuma/sigillum/releases/latest"
RELEASES_PAGE = "https://github.com/piuma/sigillum/releases/latest"

#: Environment switch, mainly for packagers and site administrators who want
#: the check gone without patching the source. Any value but "" or "0" is on.
ENV_DISABLE = "SIGILLUM_NO_UPDATE_CHECK"

#: Channels that do *not* check by default. Only a source checkout, whose
#: version is routinely *ahead* of the latest release, so a check there
#: would either say nothing or say something wrong. Everywhere else the
#: answer is worth having — a distro package included, where it reports the
#: new release without suggesting anyone install it by hand.
NO_AUTO_CHANNELS: frozenset[str] = frozenset({"source"})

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
    channel: Channel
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
        the latest release" (a source checkout between releases) all answer
        False, so the user is never nagged on a guess.
        """
        return bool(self.latest) and is_newer(self.latest, self.current)

    def channel_label(self) -> str:
        """The install channel in words. `channel` itself stays machine-readable."""
        return {
            "pip": _("PyPI (pip)"),
            "flatpak": _("Flatpak"),
            "system": _("distribution package"),
            "source": _("source checkout"),
        }.get(self.channel, _("unknown"))

    def upgrade_hint(self) -> str:
        """How this installation should be updated, in one line."""
        if self.channel == "pip":
            return _("Update with: pip install --upgrade sigillum")
        if self.channel == "flatpak":
            return _("Update with: flatpak update io.github.piuma.sigillum")
        if self.channel == "system":
            # Sigillum is not in any distribution's repositories yet: the
            # .rpm and .deb are built by the release workflow and attached to
            # the GitHub release, so `dnf upgrade` will never bring a new
            # version and saying otherwise would leave the user waiting.
            # Revisit this the day Sigillum ships in Fedora or Debian.
            return _(
                "Not in the distribution repositories yet: download the new "
                ".rpm or .deb from the release page."
            )
        if self.channel == "source":
            return _("Running from a source checkout: git pull.")
        return _("Downloads: {url}").format(url=RELEASES_PAGE)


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


def installed_channel(module_path: str | Path | None = None) -> Channel:
    """Work out how this copy of Sigillum was installed.

    *module_path* overrides the location this module was loaded from. It is
    there for the tests, which have to ask the question about a layout they
    construct rather than the one they happen to be running from — the RPM
    build runs the suite in a chroot where the answer would differ.
    """
    # Inside a Flatpak sandbox this file always exists, whatever the layout.
    if Path("/.flatpak-info").exists():
        return "flatpak"

    here = Path(module_path or __file__).resolve()
    # src/sigillum/core/update.py → the repository root is four levels up.
    if len(here.parents) > 3 and (here.parents[3] / ".git").exists():
        return "source"

    package_dir = str(here.parents[1])
    # Debian puts packages in /usr/lib/python3/dist-packages, Fedora in
    # /usr/lib/python3.N/site-packages; /usr/local is pip's system-wide target.
    if package_dir.startswith(("/usr/lib/", "/usr/lib64/", "/usr/share/")):
        return "system"

    installer = _recorded_installer()
    if installer in ("rpm", "dpkg", "dnf", "apt"):
        return "system"
    if installer == "pip":
        return "pip"
    # A virtualenv, a --user install, or /usr/local: all pip-shaped.
    if sys.prefix != sys.base_prefix or package_dir.startswith(
        (os.path.expanduser("~"), "/usr/local/")
    ):
        return "pip"
    return "unknown"


def _recorded_installer() -> str:
    """The INSTALLER file pip writes next to the dist-info, lowercased.

    Distro packages often omit it, so an empty answer means "unknown", not
    "not pip".
    """
    try:
        from importlib import metadata

        dist = metadata.distribution("sigillum")
        return (dist.read_text("INSTALLER") or "").strip().lower()
    except Exception:  # noqa: BLE001 — metadata is optional, never fatal
        return ""


def checks_enabled(settings=None) -> bool:
    """Whether an automatic check may contact the network.

    Order: the environment switch wins (that is what it is for), then the
    user's explicit preference, then the default for the install channel.
    """
    env = os.environ.get(ENV_DISABLE, "").strip()
    if env and env != "0":
        return False
    preference = (getattr(settings, "update_check", "auto") or "auto").lower()
    if preference == "on":
        return True
    if preference == "off":
        return False
    return installed_channel() not in NO_AUTO_CHANNELS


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
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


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

    channel = installed_channel()
    cache_file = cache or cache_path()
    moment = now or datetime.now(timezone.utc)

    if not checks_enabled(settings):
        return UpdateInfo(current=__version__, channel=channel, disabled=True)

    stored = _read_cache(cache_file)
    known = stored.get("latest") if isinstance(stored.get("latest"), str) else None
    last = _parse_moment(stored.get("last_check"))
    etag = stored.get("etag") if isinstance(stored.get("etag"), str) else ""

    fresh = last is not None and moment - last < CHECK_INTERVAL
    if not network or (fresh and not force):
        return UpdateInfo(
            current=__version__, channel=channel, latest=known, from_cache=True
        )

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
        return UpdateInfo(
            current=__version__, channel=channel, latest=known, from_cache=True
        )

    _write_cache(
        cache_file,
        {"last_check": moment.isoformat(), "latest": latest, "etag": new_etag},
    )
    return UpdateInfo(current=__version__, channel=channel, latest=latest)
