#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Check that every file naming a version names the same one.

Eight files carry the version number, and CI fails the release if any of
them drifts (see `.github/workflows/packages.yml`). Discovering that from
CI costs a push and a wait; discovering it from a commit costs a second.

Run by hand with `python3 scripts/check_versions.py`, or automatically
through the pre-commit hook. Exits non-zero and prints what disagrees.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _search(relative: str, pattern: str) -> tuple[str, str | None]:
    """Return (path, first capture group) for `pattern` in `relative`."""
    path = ROOT / relative
    if not path.exists():
        return relative, None
    match = re.search(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
    return relative, match.group(1) if match else None


# Each entry is the file and the pattern whose first group is the version.
# These mirror the extractions in packages.yml; when one changes there, it
# has to change here, which is the price of catching it early.
SOURCES: list[tuple[str, str]] = [
    ("pyproject.toml", r'^version\s*=\s*"([^"]+)"'),
    ("src/sigillum/__init__.py", r'^__version__\s*=\s*"([^"]+)"'),
    ("docs/Makefile", r"--package-version\s+(\S+)"),
    # The .TH line is `"sigillum X.Y.Z"`, one field among several.
    ("docs/sigillum.1", r'^\.TH\s+.*"sigillum\s+([^"]+)"'),
    ("packaging/fedora/sigillum.spec", r"^Version:\s*(\S+)"),
    # Debian's `sigillum (0.3.0-1) unstable; ...` — strip the revision.
    ("debian/changelog", r"^sigillum\s+\(([^-)]+)"),
    # The newest <release> wins: the file lists every past release too.
    ("packaging/flatpak/io.github.piuma.sigillum.metainfo.xml",
     r'<release\s+version="([^"]+)"'),
    # The newest *released* heading. `## [Unreleased]` carries no digits
    # and is skipped by the pattern, exactly as CI skips it.
    ("CHANGELOG.md", r"^##\s*\[(\d+\.\d+\.\d+)\]"),
]


def main() -> int:
    found: list[tuple[str, str | None]] = [_search(f, p) for f, p in SOURCES]

    missing = [name for name, version in found if version is None]
    versions = {version for _name, version in found if version is not None}

    width = max(len(name) for name, _ in found)
    for name, version in found:
        print(f"  {name:<{width}}  {version or '— non trovata —'}")
    # stdout and stderr are separately buffered: without this the error
    # below can land above the table it refers to.
    sys.stdout.flush()

    if missing:
        print("\nversione non trovata in:", ", ".join(missing), file=sys.stderr)
        print("il pattern non corrisponde più al file: aggiorna SOURCES",
              file=sys.stderr)
        return 1

    if len(versions) != 1:
        print(f"\nle versioni non coincidono: {', '.join(sorted(versions))}",
              file=sys.stderr)
        print("vedi i passi di rilascio in contributing.md", file=sys.stderr)
        return 1

    print(f"\ntutti gli {len(found)} file dicono {versions.pop()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
