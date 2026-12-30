#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Check the translation catalogues compile and are actually translated.

Three separate failures, all of which have happened:

  - The catalogue does not compile, usually because a `{placeholder}` in
    the translation does not match the one in the original. `msgfmt
    --check` catches it; the application would otherwise raise at the
    moment the message is shown, which may be the error path nobody runs.

  - **Fuzzy entries.** `msgmerge` guesses when a source string changes,
    and its guesses can be unrelated — it once rendered "Generate a test
    certificate?" as "Seleziona un file di certificato." A fuzzy entry is
    not used at runtime, so the user silently gets English; the wrong
    guess sits in the file looking like a translation. Never acceptable.

  - **Untranslated entries** in `po/it.po`, which is kept at 100%.
    `docs/po4a/it.po` is exempt: the man page's `.TH` date and version
    are msgids that are meant to pass through untranslated.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (catalogue, how many untranslated entries are legitimate)
CATALOGUES: list[tuple[str, int]] = [
    ("po/it.po", 0),
    # The three are the .TH fields: the date, "sigillum X.Y.Z", and the
    # manual section. Translating them would be wrong, not missing.
    ("docs/po4a/it.po", 3),
]


def _statistics(path: Path) -> tuple[int, int, int]:
    """Return (translated, fuzzy, untranslated) as msgfmt reports them."""
    # Resolved rather than spelled as a bare name, so what runs does not
    # depend on where PATH happens to point (ruff S607).
    msgfmt = shutil.which("msgfmt")
    if msgfmt is None:
        raise RuntimeError(
            "msgfmt non trovato: installa gettext (dnf install gettext)"
        )
    result = subprocess.run(  # noqa: S603
        [msgfmt, "--statistics", "--check", str(path), "-o", "/dev/null"],
        capture_output=True, text=True, check=False,
        # msgfmt translates its own statistics line: under an Italian locale
        # it says "591 messaggi tradotti." and the patterns below match
        # nothing, so every count reads zero and this check passes while
        # verifying nothing. A silent pass is worse than no check at all.
        env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"},
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "msgfmt ha rifiutato il file")

    report = result.stderr  # msgfmt writes its statistics to stderr

    def count(word: str) -> int | None:
        match = re.search(rf"(\d+)\s+{word}", report)
        return int(match.group(1)) if match else None

    translated, fuzzy, untranslated = (
        count("translated"), count("fuzzy"), count("untranslated"),
    )
    # msgfmt omits a category when it is empty, so None means zero — except
    # for `translated`, which it always prints. Missing that one means the
    # output was not what we think it is, and guessing would hide it.
    if translated is None:
        raise RuntimeError(
            f"output di msgfmt non riconosciuto: {report.strip()!r}"
        )
    return translated, fuzzy or 0, untranslated or 0


def main() -> int:
    failed = False
    for relative, allowed_untranslated in CATALOGUES:
        path = ROOT / relative
        if not path.exists():
            print(f"  {relative}: assente", file=sys.stderr)
            failed = True
            continue

        try:
            translated, fuzzy, untranslated = _statistics(path)
        except RuntimeError as ex:
            print(f"  {relative}: NON COMPILA — {ex}", file=sys.stderr)
            failed = True
            continue

        problems = []
        if fuzzy:
            problems.append(
                f"{fuzzy} fuzzy (msgmerge ha tirato a indovinare: vanno riviste)"
            )
        if untranslated > allowed_untranslated:
            problems.append(
                f"{untranslated} non tradotte, ne sono ammesse {allowed_untranslated}"
            )

        status = "; ".join(problems) if problems else f"{translated} tradotte, ok"
        print(f"  {relative}: {status}")
        if problems:
            failed = True

    sys.stdout.flush()
    if failed:
        print("\nrigenera con `make -C po pot && make -C po po`, poi traduci "
              "le voci nuove e togli i marcatori `#, fuzzy`", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
