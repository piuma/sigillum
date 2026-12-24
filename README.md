# Sigillum

Sigillum is a desktop application for digitally signing, timestamping, encrypting, and verifying documents in the following formats:

- **PAdES** (signed PDFs)
- **CAdES** (.p7m enveloping)
- **XAdES** (enveloped XML)
- **TSR / TSD** (standalone timestamp — RFC 3161 / ETSI TS 119 422)
- **Symmetric (`.enc`) and asymmetric (CMS EnvelopedData `.p7e`) encryption

It supports credentials from files (PKCS#12) and hardware tokens via PKCS#11 (YubiKey, Bit4id Digital-DNA Key, smartcards via OpenSC), RFC 3161 timestamping (level T for signatures, standalone timestamp for files), even on qualified TSAs with HTTP Basic Auth, and chain validation against the imported AgID Trust List. locally.

![Sigillum GUI](images/screenshot-gui.png "Sigillum GUI")

## Features

- PAdES Level B and T Signature
- CAdES Level B and T Signature (`.p7m` Enveloping)
- XAdES Level B and T Signature (enveloped in XML)
- Standalone Timestamp of any file: `.tsr` (evidence only, requires the original for verification) or `.tsd` (self-consistent ETSI TS 119 422 envelope with content + embedded evidence)
- Encryption of file in four ways: symmetric with password (AES-256-GCM or AES-128-GCM + PBKDF2-SHA256, authenticated), asymmetric against the configured certificate (token or file), asymmetric against a certificate from a PKCS#12 file
- Verification of PAdES/CAdES/XAdES signatures and timestamps `.tsr` / `.tsd` with separate checks for hash, signature, signer chain, timestamp, TSA chain
- **Visible signature** on PDF: preset angle, page, optional logo, and graphical selection of the frame with the mouse on the PDF preview
- **Auto-detection** of the PKCS#11 token + compatible driver
- **Preview of the signature frame** in the settings
- Device configuration, TSA (URL + optional Basic Auth) and logo persisted in `~/.config/sigillum/settings.json` (0600 because it may contain TSA passwords)
- Import of national Trust Lists (TSLs) for **any EU/EEA member state** discovered via the EU LOTL; per-country PEM bundles, multi-country verification
- Primary country derived from `$LANG` (Italian by default), with an explicit override and a list of additional countries to include in the verification trust store
- Background auto-refresh of the primary country's TSL at startup if missing or older than 30 days
- Validation of the cert chain via manual walker (necessary because qualified Italian certs often do not have the required `subjectAltName`) (`cryptography.PolicyBuilder`)
- XMLDSig verification of the TSL signature with EU LOTL-anchored trust check (ETSI TS 119 612). Supports both RSA-PKCS1v15 (most countries) and RSA-PSS/MGF1 (Germany, etc.)

Current limitations:

- LTA levels not yet implemented in the signer

[Contributing Guide](contributing.md)

## Requirements

- Linux
- Python ≥ 3.11
- GTK 3 + GObject introspection (`PyGObject`)
- Poppler with GI bindings (for PDF preview in the visible signature picker)

Python dependencies (defined in `pyproject.toml`):

- `endesive` — PAdES/CAdES signing/verification
- `PyKCS11` — token access via PKCS#11
- `cryptography` — cryptographic primitives and X.509 parsing
- `asn1crypto` — low-level CMS/X.509 manipulation
- `PyGObject` — GTK / GLib / Cairo / Poppler binding
- `requests` — HTTP calls (TSL AgID, FreeTSA CA)
- `lxml` — XAdES (XML signing)

## Installation

Sigillum is a desktop application, and every install gives you the whole of
it — the GTK interface and the command line together. GTK itself is a C
library stack: it cannot come from PyPI, so it has to be on the system
first. The `.deb`, `.rpm` and Flatpak packages below pull it in for you and
are the easiest route; the PyPI install needs two commands instead of one.

### From PyPI

Install the GTK stack from your distribution, then create the virtualenv with
`--system-site-packages` so it can see it:

```bash
# Debian / Ubuntu / Mint
sudo apt install python3-venv python3-gi python3-gi-cairo \
                 gir1.2-gtk-3.0 gir1.2-poppler-0.18

# Fedora / RHEL
sudo dnf install python3-gobject gtk3 poppler-glib
```

```bash
python3 -m venv --system-site-packages .venv
source .venv/bin/activate
pip install -U pip
pip install sigillum
```

`--system-site-packages` is what makes this quick: pip finds the distribution's
PyGObject already installed and compiles nothing.

Skip those steps and pip will try to build PyGObject from source, which fails
on a machine without the C development headers — the error names `cairo` and
`meson` and says nothing about GTK:

```
Run-time dependency cairo found: NO (tried pkg-config)
ERROR: Dependency "cairo" not found
```

Building it on purpose is possible (`libcairo2-dev libgirepository-2.0-dev
build-essential python3-dev pkg-config` on Debian, `cairo-devel
cairo-gobject-devel glib2-devel gcc python3-devel` on Fedora), but you still
need `gir1.2-gtk-3.0` / `gtk3` at runtime, so it buys nothing.

### From `.deb` / `.rpm` package

Native packages are published as assets on every [GitHub Release](https://github.com/piuma/sigillum/releases). Pick the file matching your distro:

```bash
# Fedora / RHEL
sudo dnf install ./sigillum-<VERSION>.fc44.noarch.rpm
```

```bash
# Debian / Ubuntu / Mint
sudo apt install ./sigillum_<VERSION>_all.deb
```

The packages declare all runtime dependencies (GTK 3, Poppler, `python3-endesive`, etc.) so no virtualenv is needed. Shell completion (bash and zsh) is installed automatically. To build the packages yourself instead of downloading them, see [`packaging/README.md`](packaging/README.md).

#### Verifying what you downloaded

Every release asset is signed, and so is the `SHA256SUMS` file listing them. The quick check needs nothing but coreutils:

```bash
sha256sum -c SHA256SUMS
```

That tells you the files are intact, not who made them. For that, there are two ways; either is enough.

**With the GitHub CLI**, which most people already have, and which needs no identity string typed correctly (releases from v0.2.6 onwards):

```bash
gh attestation verify sigillum_<VERSION>-1_all.deb --repo piuma/sigillum
```

**With [cosign](https://github.com/sigstore/cosign)**, which checks the bundle shipped beside the file and so works even for a copy mirrored off GitHub — replace `<VERSION>` with the tag you downloaded:

```bash
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity \
    "https://github.com/piuma/sigillum/.github/workflows/release.yml@refs/tags/v<VERSION>"
```

There is no signing key to trust, and none to steal: both are keyless, and both attest the same thing — that *this exact file was produced by the release workflow of this repository, at that tag*. They differ only in where the evidence lives: the attestation is served by GitHub's API, while the cosign bundle travels next to the file and is checkable against the public transparency log by anyone, including someone who mirrored these packages elsewhere.

Verifying `SHA256SUMS` and then running `sha256sum -c` covers every asset; each `.rpm` and `.deb` also carries its own `.sigstore.json` bundle if you prefer to check one file directly.

Packages published to PyPI carry [PEP 740](https://peps.python.org/pep-0740/) attestations, which PyPI verifies and displays on the project page.

#### Distro compatibility matrix

Sigillum needs `python3-cryptography >= 42.0`. Older distros ship 38–41:

| Distro                   | `python3-cryptography` | `.deb`/`.rpm` |
|---------------------------------|------:|-------------------------|
| Debian 12 (Bookworm)            | 38.0  | ❌ — use **pipx** below |
| Ubuntu 22.04 LTS (Jammy)        | 3.4   | ❌ — use **pipx** below |
| Ubuntu 24.04 LTS (Noble)        | 41.0  | ❌ — use **pipx** below |
| Linux Mint 22 (on 24.04)        | 41.0  | ❌ — use **pipx** below |
| Debian 13 (Trixie)              | 43.0  | ✅                      |
| Ubuntu 24.10 (Oracular) / 25.04 | 43.0+ | ✅                      |
| Linux Mint 22.1+                | 43.0+ | ✅                      |
| Fedora 41+                      | 43.0+ | ✅                      |

On distros marked ❌ the system `python3-cryptography` is too old to satisfy the `.deb` dependency. Install via **pipx** instead — pip pulls a recent `cryptography` wheel into an isolated environment without touching system packages:

```bash
sudo apt install -y pipx \
    python3-gi gir1.2-gtk-3.0 gir1.2-poppler-0.18 \
    build-essential python3-dev swig

pipx install --system-site-packages sigillum
```

`--system-site-packages` lets pipx reuse `PyGObject` from the host so it doesn't have to build it from source.

### Shell completion (PyPI / source install)

`.deb` and `.rpm` packages install bash and zsh completions automatically. With `pip install` you can enable them manually from the source tree:

```bash
# bash (per-user)
mkdir -p ~/.local/share/bash-completion/completions
cp completion/bash/sigillum ~/.local/share/bash-completion/completions/

# zsh — add the directory to $fpath in ~/.zshrc, e.g.:
#   fpath=(~/.zsh/completions $fpath); autoload -U compinit; compinit
mkdir -p ~/.zsh/completions
cp completion/zsh/_sigillum ~/.zsh/completions/
```

Regenerate after CLI changes with `make completion` (requires `pip install '.[dev]'`).

### From source

For development or to run the latest unreleased changes. The same system GTK
packages as the PyPI install are needed first — see [From PyPI](#from-pypi).

```bash
git clone https://github.com/piuma/sigillum.git
cd sigillum
python3 -m venv --system-site-packages .venv
source .venv/bin/activate
pip install -U pip
pip install -e .
```

### Tests

```bash
pytest -m "not network and not hardware and not gui"   # the default suite
```

Three markers carve out the tests that depend on something other than the
code:

| Marker | Needs | Where it runs |
|---|---|---|
| `network` | a TSA and the EU trust lists | weekly, on a schedule |
| `hardware` | a YubiKey or a smartcard, plus `$SIGILLUM_PIN` | by hand |
| `gui` | PyGObject, GTK 3 and a display | its own CI job, under Xvfb |

`gui` is separate from the other two because the dependency is the toolkit,
not the outside world: PyGObject is not a runtime dependency of the package
— `cli.py` imports the GUI lazily — so the main test job never installs it.
`tests/test_gui.py` skips itself when `gi` is missing or no display is
available, which keeps a bare `pytest` green everywhere but also means a
*skipped* GUI suite looks much like a passing one. On a desktop:

```bash
pytest -m gui            # or, headless:  xvfb-run -a pytest -m gui
```

## Startup

After installation:

```bash
sigillum # starts the GUI (default)
sigillum --help # lists CLI subcommands
```

Or without an install script:

```bash
PYTHONPATH=src python -m sigillum [subcommand]
```

## Quick Use

1. Open the **Settings** tab.
2. **Signing Device**: Choose PKCS#12 File or PKCS#11 Token.
- For the token: click **"🔍Automatically detect token"** — Sigillum tries known PKCS#11 drivers (YubiKey, Bit4id, OpenSC, and Bit4id installed under `~/infocamere`, `~/aruba`, `~/dike*`) and select the first one that returns certificates.
- For the file: if you have no certificate yet and only want to try Sigillum out, click **"🧪 Generate a test certificate"**. It writes a self-issued certificate and the CA that issued it. This is **not a qualified certificate and has no legal value** — signatures made with it are reported as not trusted everywhere, and the certificate says so in its own subject name, which is what whoever receives your signature will read. To follow a signature through to a trusted verdict, add the generated CA under *Additional trusted CA*; Sigillum will not add it for you.
3. **Timestamp (TSA)**: Optional. Choose a preset (FreeTSA, Aruba PEC, Tinexta InfoCert, Namirial, DigiCert) or enter a custom URL. If the TSA requires HTTP Basic Auth (qualified Italian TSAs), enter your username and password.
4. **Visible signature**: Optional PNG/JPG logo that will appear to the left of the signature text. The preview shows how the box will look.
5. **AgID Trust List**: Click "Import from TSL AgID" to download the certificates of qualified Italian CAs. Sigillum can also do this automatically if the file is more than 30 days old or has never been imported.
6. Save.
7. Go to **Sign**: select the file, optionally enable timestamping and visible signature (with position presets or "🖱 Draw on PDF..." to select with the mouse), enter your PIN/password, and sign.
8. **Standalone Timestamp** (without signature): go to the **Timestamp** tab, select any file, choose TSR or TSD format (see the dedicated section below), and click "Timestamp." The output is saved alongside the source as `documento.ext.tsr` or `documento.ext.tsd`.
9. Verify signed or stamped files from the **Verify** tab: the format is deduced from the extension (`.pdf`, `.p7m`, `.xml`, `.tsr`, `.tsd`). For `.tsr` files, the original file is also requested. The trust store uses the imported AgID TSL by default; additional CAs (including for the TSA) can be added from the "Additional Options" tab.

## CLI

All GUI functions are also available from the command line. Without
subcommands, `sigillum` launches the GUI; with a subcommand, it performs the operation
and exits. PINs and passwords can be passed via an environment variable or an
interactive prompt.

| Variable | For what |
|---|---|
| `SIGILLUM_PIN` | PKCS#11 token PIN |
| `SIGILLUM_PASSWORD` | PKCS#12 file password / symmetric password |
| `SIGILLUM_TSA_PASSWORD` | TSA HTTP Basic Password |

Available subcommands:

```bash
sigillum sign <file> [-o OUT] [--level B|T|LT] [--visible] [--position …] 
[--image LOGO] [--reason …] [--cert P12 | --lib LIB --cert-id ID] 
[--tsa URL --tsa-user U --tsa-password P]
sigillum verify <file> [--original FILE] [--trusted CA.pem] [--tsa-trusted CA.pem] 
[--check-revocation] [--json]
sigillum extract <file.p7m> [-o OUT] [--shallow]
sigillum timestamp <file> [-o OUT] [--format tsr|tsd] [--tsa URL …]
sigillum encrypt <file> [-o OUT] [--mode sym|asym] [--algo AES-256|AES-128] 
[--recipient CERT.p12]
sigillum decrypt <file> [-o OUT] [--cert P12 | --lib LIB --cert-id ID]
sigillum tsl-import
sigillum detect [--json]
sigillum config show [--json]
sigillum config set [--cert P12 | --lib LIB --cert-id ID]
[--tsa URL --tsa-user U --tsa-password P]
[--image LOGO --position …] [--update-check auto|on|off]
sigillum version [--check] [--json]
sigillum gui
```

The signature format is derived from the file extension (`.pdf` → PAdES,
`.xml` → XAdES, otherwise CAdES). Credentials and the TSA use the
saved configuration if explicit flags are not passed. At level B,
no TSA is contacted, even if one is present in the Settings — to
apply a timestamp, use `--level T` (or `--level LT`).

`verify` reports two things beyond the cryptographic checks:

- **Coverage** (PDF only). A PDF signature protects the byte ranges it lists,
  not "the file", so content appended afterwards leaves the signature intact
  while changing the document. Sigillum reports how many bytes are actually
  covered and refuses to call the file valid when the appended revision is not
  accounted for. A revision that only adds LT validation data (the `/DSS` a
  `--level LT` signature appends) is reported as such, not as tampering.
- **Revocation**. OCSP responses and CRLs embedded in an LT signature (CAdES
  `RevocationValues`, PAdES `/DSS`, XAdES `xades:RevocationValues`) are always
  checked, offline, and are verified against the issuing CA before being
  believed. `--check-revocation` additionally queries OCSP, then CRL, for
  signatures that carry no validation data of their own. A revocation dated
  after a *trusted* timestamp does not invalidate the signature — unless the
  reason is a key or CA compromise.

Examples:

```bash
# PAdES B signature with .p12
SIGILLUM_PASSWORD=secret sigillum sign document.pdf --cert my.p12 -o document.signed.pdf

# PAdES T signature with visibility in the lower right corner + logo
SIGILLUM_PASSWORD=secret sigillum sign report.pdf --cert my.p12 \
--level T --tsa https://freetsa.org/tsr \
--visible --position bottom-right --image logo.png --reason "Approved"

# PAdES LT signature with YubiKey token
SIGILLUM_PIN=123456 sigillum sign report.pdf \
--lib /usr/lib64/libykcs11.so.2 --cert-id 02:9c67ef95f0e64305 \
--level LT --tsa https://freetsa.org/tsr

# Verify with JSON output (parseable by script)
sigillum verify document.signed.pdf --json

# Extract the original document carried inside an enveloping .p7m
sigillum extract document.pdf.p7m            # writes document.pdf

# Standalone timestamp .tsd with TSA configured
sigillum timestamp document.pdf --format tsd

# AES-256 symmetric encryption + decryption
SIGILLUM_PASSWORD=pwd sigillum encrypt secret.txt -o secret.enc
SIGILLUM_PASSWORD=pwd sigillum decrypt secret.enc -o secret.recovered.txt

# Asymmetric encryption to a recipient (cert in .p12, public key)
sigillum encrypt secret.txt --mode asym --recipient recipient.p12

# Import TSL AgID and token detection
sigillum tsl-import
sigillum detect
```

Exit code: `0` success, `1` User error (incorrect argument, missing file),
`2` Service error (TSA unreachable, network), `3` Signature verification failed
(untrusted chain, invalid hash, etc.).

## Validation status (ETSI EN 319 102-1)

`sigillum verify` prints two verdicts, and they answer different questions.

`Overall: VALID` is Sigillum's own: may you act on this document? It drives
the exit code and the GUI badge.

`ETSI EN 319 102-1:` is the same evidence in the vocabulary every other
European validator speaks — a *main status indication* (`TOTAL-PASSED`,
`TOTAL-FAILED`, `INDETERMINATE`) with a *sub-indication* naming the reason.
It is what lets you compare a result with the EU DSS or a national validator
instead of translating a boolean by hand. Both appear in `--json` as
`all_valid` and `etsi`.

```
Overall: VALID
ETSI EN 319 102-1: INDETERMINATE (TRY_LATER)
  no revocation information: the signature carries none and none was fetched
  (use --check-revocation)
  This may change with more validation material or at a later time.
```

That example is not a contradiction, it is the point. Nothing is known to be
wrong with the signature, so Sigillum accepts it; but nobody checked whether
the certificate had been revoked, and the standard does not call a signature
validated on checks that were never run. The two verdicts may differ only in
that direction — a `TOTAL-PASSED` on a signature Sigillum rejects would be a
bug, and the test suite asserts it cannot happen.

The mapping follows **ETSI EN 319 102-1 V1.4.1 (2024-06)**, Table 6 — the
edition referenced by Commission Implementing Regulation (EU) 2025/1945.
`can_change_later` in the JSON comes from Table 7 of the same document and
tells you whether fetching more material would settle an `INDETERMINATE`.

Signature policies, algorithm expiry, timestamp ordering and CA revocation
are rows of Table 6 that Sigillum has no data for; it never returns those
sub-indications rather than guessing at them. Standalone `.tsr`/`.tsd`
timestamps get no ETSI status at all: they are not AdES signatures and this
process does not describe them.

## Update check

Sigillum can tell you when a newer release has been published. It asks the
GitHub releases API — never PyPI, whose version appears at tag time, before
the packages of that release exist — at most once a day, and the request
carries no identifier: not a machine id, not a usage counter, not even the
running version in the `User-Agent`. Failure is silent by design: offline, a
blocked proxy or a rate limit all mean "say nothing".

It does not try to work out how Sigillum was installed. If a newer release
exists it says so and links to the release page — where the notes, the
tarball, the `.rpm` and the `.deb` all are — and leaves the update itself to
you. A copy running *ahead* of the latest release, as a checkout between
releases usually is, is never told to downgrade.

```bash
sigillum version                  # installed version, no network
sigillum version --check          # ask GitHub now
sigillum config set --update-check on    # or: auto (default), off
```

In the GUI the check runs **once at startup** — never on a timer, never
before a signature — and a bar appears at the top of the window only if
there is actually something newer. Settings → About shows the state and has
a "Check now" button.

`SIGILLUM_NO_UPDATE_CHECK=1` disables it entirely, whatever the
configuration says. It exists so that packagers and administrators do not
have to patch the source to get a program that never reaches out on its own.

## Multi-country eIDAS support

Sigillum supports the Trust Lists of every EU/EEA member state. The list of countries is discovered dynamically from the EU LOTL (`https://ec.europa.eu/tools/lotl/eu-lotl.xml`) — no hardcoded URLs.

**Primary country**: derived from `$LANG` (e.g. `it_IT` → Italy, `de_DE` → Germany). Override via the GUI dropdown or the CLI:

```bash
sigillum config set --country DE              # set the primary country
sigillum config set --country ""              # clear → fall back to $LANG
```

**Active countries** (those whose CAs are loaded into the verification trust store): defaults to the primary one. Add more to verify signatures issued in other countries:

```bash
sigillum config set --active-countries IT,DE,FR
```

**Per-country import**:

```bash
sigillum tsl-import                # imports the primary country
sigillum tsl-import --country DE   # import a specific country
sigillum tsl-list                  # show every imported country with its age
```

The TSL XMLDSig signature is verified against the certificates published in the EU LOTL (LOTL-anchored trust). Both PKCS1v15 and PSS/MGF1 signatures are accepted — the former is used by Italy and most member states, the latter by Germany among others.

In the GUI, the **Settings → TSL** panel shows a primary-country dropdown, a list of imported countries with per-row refresh/remove buttons, and a *"+ Add EU country"* dialog.

## PKCS#11 Token

Auto-detection proven on:

- **YubiKey** PIV — `libykcs11.so.2`
- **Bit4id Digital-DNA Key** (CCIAA / InfoCamere / Aruba / Namirial token) — proprietary `libbit4xpki.so`, from Aruba Sign / InfoCamere Sign Desktop / Dike
- Generic **CNS / CIE Smartcards** via `opensc-pkcs11.so` (OpenSC)

For live testing with YubiKey (requires hardware + PIN via env):

```bash
SIGILLUM_PIN=<pin> .venv/bin/python tests/test_pkcs11_yubikey.py
```

## Note on Italian CNS cards and OpenSC
OpenSC cannot read the *qualified signing certificate* (DS) on most Italian CNS cards (Athena, IDEMIA, Bit4id JS, etc.): only the authentication certificate (CNS) is visible. The signing key/cert pair is protected by **Secure Messaging** with a static symmetric key embedded in the vendor's proprietary PKCS#11 module, and OpenSC has no way to derive it — `pkcs11-tool --list-objects` and `pkcs15-tool -D` will simply not show the DS object. Additionally, the DS object location is not standardised: every manufacturer chooses its own. This is tracked upstream in [OpenSC#2782](https://github.com/OpenSC/OpenSC/issues/2782) and is unlikely to be fixed without reverse-engineering each vendor's SM key.

Practical consequence: to sign with an Italian CNS / firma qualificata you must install the **proprietary middleware** shipped with Aruba Sign / InfoCamere Sign Desktop / Dike (`libbit4xpki.so` and friends). Sigillum's auto detect token function already prefers the proprietary driver over OpenSC when both are present.

We sincerely hope that the SM key can be extracted to allow OpenSC to work with Italian CNS and to prefer OpenSC to proprietary drivers.

## Standalone Timestamp (TSR / TSD)

In addition to timestamping **within a signature** (PAdES/CAdES/XAdES level T), Sigillum can timestamp any file without signing it—useful for proof-of-existence, audit trail, archiving, etc.

The output format is optional:

- **TSR** (`.tsr`) — the file contains only the TSA response (DER `TimeStampToken` RFC 3161): the SHA-256 fingerprint of the document, the `gen_time` certified by the TSA, and the TSA signature itself. It's small (~4-5 KB), but you need the original file to verify it.
- TSD (`.tsd`) — ETSI TS 119 422 TimeStampedData envelope (CMS ContentInfo with OID `1.2.840.113549.1.9.16.1.31`) containing both the TSR and the complete original file. It's self-consistent: verification doesn't require any additional files.

| Feature | TSR | TSD |
|---|---|---|
| Size | small (TST only, ~4-5 KB) | TST + original file + metadata |
| File to verify | the `.tsr` + the original | the `.tsd` only |
| Interop | Pure RFC 3161 | ETSI TS 119 422 (Aruba/InfoCert/Namirial) |
| When to use it | You already have the file and just want to timestamp it | Long-term preservation, archiving |

To generate a timestamp: **Timestamp** tab → file → TSR/TSD radio → "Timestamp". The TSA URL is read from the Settings ("Timestamp" section); if the TSA is an Italian QTSP with HTTP Basic Auth, the username/password must also be entered.

To verify it: **Verify** tab → select the `.tsr` or `.tsd` file like any other signed file. If it is a `.tsr`, a second file chooser will appear where you can specify the corresponding original document. Verification produces the same flags as signatures: hash valid, signature valid, cert trusted, timestamp gen_time, TSA trusted.

Extracting content from a `.tsd` (without verification) — useful from a script:

```python
from sigillum.core.timestamp import extract_tsd_content
fname, content = extract_tsd_content("document.txt.tsd")
# fname == "document.txt" (if present in the MetaData)
# content == bytes of the original file
```

## Encryption

Sigillum encrypts one or more files with four modes, accessible from the **Encrypt** tab:

### Symmetric with password

Container in **SIGILLUM** format (custom, well-defined), version 2: magic `SIGILLUM` + version + algorithm name + salt (16B) + nonce (12B) + ciphertext + GCM tag. Key derivation via **PBKDF2-SHA256 with 600,000 iterations** (NIST SP 800-132 2024 recommendation). **AES-GCM**, with the header authenticated as associated data — so a modified file is rejected, and a wrong password is detected with certainty rather than by a padding heuristic.

Selectable algorithms:

| Algorithm | Key | Note |
|---|---|---|
| **AES-256-GCM** *(default)* | 256 bit | recommended |
| **AES-128-GCM** | 128 bit | faster, adequate security |

Output: `<original>.enc`.

**Version 1 containers** (AES/3DES/Blowfish in CBC + PKCS#7, written by Sigillum 0.2.x) are still decrypted, silently, so no existing file becomes unreadable. They are never written again, and they are not authenticated — see [SECURITY.md](SECURITY.md). 3DES and Blowfish were removed from the menu: both have 64-bit blocks and both are deprecated.

### Asymmetric (CMS EnvelopedData)

Compatible with **RFC 5652 EnvelopedData** (the same one produced by Aruba Sign, Dike, and InfoCamere when "Encrypt for recipient X"). Outer layer: ContentInfo with `content_type=enveloped_data`. Content encrypted with a random AES-256-CBC session key; the session key is wrapped with the recipient's public RSA key via **RSAES-PKCS1-v1.5**.

Two flows:

- **To the certificate configured** in Settings — useful for "self-encryption" (archive use, preservation)
- **To a certificate from a `.p12` file** — useful for encrypting to a third party (upload the `.p12` with the recipient's public key)

Output: `<original>.p7e`.

### Decryption

Auto-detect the format from the file contents:

- Magic `SIGILLUM` → the password is requested and the algorithm name is read from the container
- ContentInfo with `enveloped_data` → the credential (PKCS#11 token or `.p12` file) is used to unenvelope the session key and then decrypt the contents

Output: `<original>.dec` (`.enc`/`.p7e` extension removed).

Python API (scriptable use):

```python
from sigillum.core.crypto import encrypt_symmetric, decrypt_symmetric
blob = encrypt_symmetric(b"secret data", "passw0rd", algorithm="AES-256")
recovered = decrypt_symmetric(blob, "passw0rd")
```

```python
from sigillum.core.crypto import encrypt_asymmetric, decrypt_asymmetric
from sigillum.core.credentials import FileProvider
cred = FileProvider("destinatario.p12").unlock("destinatario.p12", "pwd")
blob = encrypt_asymmetric(b"secret data", cred.certificate)
# … who has the private key:
recovered = decrypt_asymmetric(blob, cred)
```

## Changelog

What changed in each release is in [CHANGELOG.md](CHANGELOG.md).

## Security

To report a vulnerability, and to read what Sigillum does and does not
guarantee — where trust in the trust lists bottoms out, why password
encryption protects confidentiality but not integrity, what a verification
verdict is worth — see [SECURITY.md](SECURITY.md).

Please do not report a security problem in a public issue.

## License

This program is released under the terms of the GNU General Public License (GNU GPL), either version 3.0, or (at your option) any later version.

You can find a copy of the license in the file LICENSE.


