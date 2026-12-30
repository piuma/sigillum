## Installation with development tools

For development tools (pytest, ruff):

```bash
pip install -e .[dev]
```

### Pre-commit checks

The cheap half of CI also runs locally, so a mistake costs a second
instead of a push and a wait. Install the hooks once per clone:

```bash
pip install pre-commit        # or: dnf install pre-commit
pre-commit install
pre-commit install --hook-type pre-push
```

On commit: ruff, whitespace and file hygiene, a private-key scan, the
check that all eight files naming a version agree, and the check that the
translation catalogues compile and are fully translated. All of it in
well under a second.

On push: the offline test suite as well, since a minute is too long to
sit on every commit.

Both can be bypassed with `--no-verify` when you know what you are doing.
To run everything by hand without committing:

```bash
pre-commit run --all-files
pre-commit run --hook-stage pre-push --all-files   # includes the suite
```

The two project-specific checks are plain scripts and work on their own:

```bash
python3 scripts/check_versions.py
python3 scripts/check_catalogs.py
```

Note that the ruff pin in `.pre-commit-config.yaml` must match the one in
`.github/workflows/tests.yml`. If they drift, the hook passes and CI
fails, which is the round trip the hook is there to prevent.

## Trust stores and TSL

National trust lists are discovered through the EU LOTL, so no URL is
hardcoded. The PEM bundles are written per country under
`~/.local/share/sigillum/trusted/`:

- `<cc>-eidas-signing.pem` — that country's qualified signatory CAs
  (for Italy, ~356 certificates)
- `<cc>-eidas-tsa.pem` — its qualified TSA CAs (for Italy, ~29)

The parser filters out the `withdrawn` and `deprecatedatnationallevel` states, separates by service type (signature vs. timestamping), and deduplicates by SHA-256 fingerprint.

A national TSL's enveloped XMLDSig **is** verified (ETSI TS 119 612, RSA-PKCS1v15
and RSA-PSS/MGF1) against the signing certificates the LOTL publishes for that
country. The LOTL itself is trusted on the strength of HTTPS to `ec.europa.eu`
alone — its own signature is not checked, so the chain bottoms out in the web
PKI rather than in the certificates published in the Official Journal. Pinning
those is the next hardening step; see [SECURITY.md](SECURITY.md).

Chain validation (both signer and TSA) uses a manual walker (`_verify_cert_chain` in `core/verifier.py`) based on `Certificate.verify_directly_issued_by()`. This is necessary because `cryptography.x509.verification.PolicyBuilder().build_client_verifier()` (used by `endesive`) is TLS-specific and requires `subjectAltName` on the leaf—which is absent in most Italian qualified certificates.

## Translations (i18n)

The interface (GUI + CLI) is internationalized via [GNU gettext](https://www.gnu.org/software/gettext/).
The source language is English; translations live in `po/<lang>.po`.
Italian (`po/it.po`) is currently available.

Workflow:

```bash
# Regenerate the template after source changes
make -C po pot

# Synchronize existing .po files with new msgid files
make -C po po

# Compile to .mo for local testing (without installing the package)
make -C po compile
PYTHONPATH=src LANG=it_IT.UTF-8 python -m sigillum --help
PYTHONPATH=src LANG=en_US.UTF-8 python -m sigillum --help
```

Add a new language (e.g., German `de`):

```bash
msginit --input=po/sigillum.pot --locale=de --output=po/de.po
echo de >> po/LANGUAGES
# … translate po/de.po …
make -C po compile
```

The distro packages (RPMs and DEB) automatically compiles and installs the `.mo` files
under `/usr/share/locale/<lang>/LC_MESSAGES/sigillum.mo`.

### Man page

The manual page is in `docs/sigillum.1` (English, source). Translations
are managed with [po4a](https://po4a.org/): the Italian translation lives in
`docs/po4a/it.po` and is compiled into `docs/build/it/sigillum.1` when
packages are built.

```bash
make -C docs pot # regenerates the template after modifying sigillum.1
make -C docs po # synchronizes existing .po files
make -C docs man # produces docs/build/<lang>/sigillum.1
```

Packages install English under `/usr/share/man/man1/` and any
translations under `/usr/share/man/<lang>/man1/`. `man sigillum` automatically chooses
the language based on `$LANG`.

## Creating native-distro packages

- **RPM (Fedora):** spec in `packaging/fedora/sigillum.spec` — compliant with the
Fedora Packaging Guidelines (macros `%pyproject_*`, rpmautospec, `%check`
which excludes network/hardware tests).

```bash
TAG=v0.1.0
git archive --format=tar.gz --prefix=sigillum-${TAG#v}/ HEAD \
-o ~/rpmbuild/SOURCES/sigillum-${TAG#v}.tar.gz
rpmbuild -ba packaging/fedora/sigillum.spec
```

- **DEB (Debian / Ubuntu / Mint):** `debian/` directory in the root —
debhelper 13 + `pybuild-plugin-pyproject`, copyright in DEP-5 format.

```bash
dpkg-buildpackage -us -uc -b
```

`python3-endesive` is not yet in the official Debian/Fedora repositories —
the packaging scaffolds are in `packaging/python3-endesive/`
(Debian) and `packaging/fedora/python-endesive.spec` (Fedora).

For prerequisites, details, and distro review workflow, see `packaging/README.md`.

## Test

Complete execution:

```bash
pytest -q
```

Offline tests that run without external dependencies:

```bash
pytest -q tests/test_pades_sign.py
pytest -q tests/test_pades_roundtrip.py
pytest -q tests/test_pades_visible.py
pytest -q tests/test_cades_roundtrip.py
pytest -q tests/test_xades_roundtrip.py
pytest -q tests/test_settings.py
pytest -q tests/test_detection.py
pytest -q tests/test_crypto.py
pytest -q tests/test_verify_hardening.py  # coverage + revocation checks
pytest -q tests/test_vectors.py           # the vector corpus, via API and CLI
```

### Vector corpus

`tests/vectors.py` generates a corpus of signed artifacts — most of them
broken on purpose — each paired with the verdict the verifier must reach:
content edited inside the signed range, an incremental update appended after
it, an untrusted root, a revoked certificate, an OCSP response signed by a CA
with no authority over it, and the cases that must *not* be flagged (a DSS-only
LT tail, two sequential signatures). `tests/test_vectors.py` asserts every
verdict twice: through the verifier API, and through `sigillum verify` in a
fresh interpreter.

Nothing is committed as a binary: the corpus is rebuilt from the in-process
test PKI, so certificates never expire. To materialise it for cross-checking
against other validators (Dike, Acrobat, the EU DSS demo validator):

```bash
PYTHONPATH=src python3 tests/vectors.py --out /tmp/sigillum-vectors
# writes 17 vectors, the trust anchors, and a README explaining each case
```

Tests requiring networking:

```bash
pytest -q tests/test_tsl.py # download the AgID TSL
pytest -q tests/test_tsa_live.py # B/T signature to FreeTSA
pytest -q tests/test_timestamp.py # timestamp Standalone TSR + TSD via FreeTSA
```

Live YubiKey test (requires hardware + PIN via env):

```bash
SIGILLUM_PIN=<pin> .venv/bin/python tests/test_pkcs11_yubikey.py
```

## Project Structure

```text
src/sigillum/
__main__.py # entry point: dispatcher CLI/GUI
cli.py # CLI argparse with subcommands (sign/verify/encrypt/…)
core/
credentials.py # provider file (PKCS#12/PEM) and PKCS#11 (with sign + rsa_decrypt)
crypto.py # symmetric (AES/3DES/Blowfish) + asymmetric (CMS EnvelopedData) encryption
detection.py # auto-detection token + PKCS#11 driver
settings.py # configuration persistence (JSON in XDG_CONFIG)
signer.py # PAdES/CAdES/XAdES signing + visible appearance
timestamp.py # standalone TSR timestamp (RFC 3161) + TSD (ETSI TS 119 422);
              # the timestamp *inside* a signature is endesive's, not ours
tsl.py # download and parse TSL AgID
verifier.py # verification + chain walker (PAdES/CAdES/XAdES + TSA)
gui/
app.py # GTK application (Signature/Mark/Encrypt/Verify/Settings)
signature_picker.py # Poppler+Cairo dialog to draw the signature box
tests/
fixtures.py # helper: minimal PDF, self-signed CA→signer chain
test_pades_*.py # PAdES signature/verification/visible signature
test_cades_*.py # signature/verificationica CAdES enveloping
test_xades_*.py # XAdES enveloped signing/verification
test_settings.py # JSON roundtrip + 0600 permissions
test_detection.py # Driver/token auto-detection
test_crypto.py # Symmetric + asymmetric roundtrip encryption
test_tsl.py # AgID TSL parsing (network)
test_tsa_live.py # T-level signing against FreeTSA (network)
test_timestamp.py # Standalone TSR + TSD timestamp via FreeTSA (network)
test_pkcs11_yubikey.py # Signing with a real YubiKey (hardware)
```

## Steps to create new release

For example if v0.2.1 is the new version, the sequence is:

Steps:

1. Bump the version in all files (the only double-check worth doing — the workflow will fail the version check if one is misaligned):
  - pyproject.toml => version = "0.2.1"
  - src/sigillum/__init__.py => __version__ = "0.2.1"
  - docs/Makefile => --package-version 0.2.1
  - docs/sigillum.1 => sigillum 0.2.1
  - packaging/fedora/sigillum.spec → Version: 0.2.1 (was still 0.1.0)
  - debian/changelog => new sigillum entry (0.2.1-1) ... (was still 0.1.0-1)
  - (opt.) packaging/flatpak/io.github.piuma.sigillum.metainfo.xml => new <release version="0.2.1" date="...">

   The `.TH` line of `docs/sigillum.1` carries the date and version as
   translatable strings, so changing it leaves `docs/po4a/it.po` pointing at
   msgids that no longer exist. Run `make -C docs pot && make -C docs po`
   after the bump and check with `msgfmt --statistics -o /dev/null
   docs/po4a/it.po` that the count has not moved.
2. Move the `## [Unreleased]` entries of CHANGELOG.md under a new
   `## [0.2.1] — <date>` heading, add the compare link at the bottom, and
   leave `## [Unreleased]` empty above it. Mirror the same entries into
   `debian/changelog` (the `.deb` needs them in Debian's format). The CI
   version check fails if the newest released heading in CHANGELOG.md does
   not match `pyproject.toml`.
3. Commit, and **push the commit on its own first**. `tests.yml` runs the
   suite, ruff and both package builds on an ordinary push, so a packaging
   mistake surfaces here, while it still costs a commit to fix. Discovering
   one with the tag already pushed is the awkward case, and the point of
   waiting.
4. Once that run is green, tag `v0.2.1` and push the tag. That triggers
   `release.yml`.
5. **PyPI publishes by itself, and cannot be undone.** The `pypi`
   environment has no required reviewers, so nothing pauses for approval:
   the moment the tag lands, the sdist and wheel go up. PyPI does not allow
   re-uploading a version, so a mistake needs a new version number, never a
   correction in place. (If you would rather have a gate, add a required
   reviewer to the `pypi` environment in the repository settings and this
   step changes to "approve the deployment".)
6. Draft release: once the `.rpm` and `.deb` are built, a draft appears at
   https://github.com/piuma/sigillum/releases. It carries ten assets — the
   four packages (`sigillum-*.rpm`, `python3-endesive-*.rpm`,
   `sigillum_*.deb`, `python3-endesive_*.deb`), `SHA256SUMS`, and a
   `.sigstore.json` cosign bundle for each of those five. The packages also
   get a GitHub build attestation, which lives in the API rather than among
   the assets.
7. Replace the generated release body — by default it is only the "Full
   Changelog" link — with the entries from this version's CHANGELOG.md
   section, then click **Publish release**. This is the one manual gate in
   the whole sequence, and it comes *after* PyPI has already published.
