# Changelog

All notable changes to Sigillum, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Security** entries mark changes where the old behaviour could have made an
invalid signature look valid, or exposed something it should not have. If you
are upgrading for one of those, the detail is in [SECURITY.md](SECURITY.md).

`debian/changelog` carries the same history in Debian's format, for the `.deb`;
it begins at 0.2.1, since 0.2.0 was never packaged. This file is the canonical
one.

## [Unreleased]

### Added

- **Settings → Signing device** can generate a test certificate when the
  source is a file. Until now, trying Sigillum without a smart card or a real
  PKCS#12 meant the entire signing half of the application was unreachable:
  you could verify other people's files and nothing else.

  The button writes a throwaway CA and a signing certificate under it, and
  selects the result. What it produces **is not a qualified certificate and
  cannot be**, so signatures made with it are reported as not trusted — by
  Sigillum and by every other tool. That is the correct outcome, and it is a
  property of the chain rather than of the interface: nothing has to remember
  to enforce it.

  The warning is written into the certificate's own subject name, not only
  into the dialog, because the subject is what reaches whoever *receives* the
  signature. The issuing CA is saved next to the certificate so it can be
  added under *Additional trusted CA* and the flow followed through to a
  trusted verdict; Sigillum does not add it on its own.

  The chain builder moved out of the test fixtures into
  `sigillum.core.selfsign`, which the fixtures now import, so there is one
  implementation rather than two.

### Fixed

- PAdES signing could fail outright with a qualified certificate and a
  national TSA, reporting only `Signing failed:` with nothing after the
  colon ([#9]). The space reserved in the PDF for the finished signature was
  a fixed 8192 bytes, decided before the signature exists and never checked
  against the credential actually in use. The smallest case the test suite
  can build — a two-certificate chain and a FreeTSA token — already filled
  7136 of it: 1775 of certificates, 4653 of timestamp token, 708 of CMS
  structure. A real qualified chain is several times larger than that test
  chain, and a national QTSA token embeds its own chain in turn, so the slot
  overran. endesive asserts that the signature fits, and its assertion
  carries no message, which is where the empty error came from.

  The reservation is now computed from the certificates being embedded plus
  a generous allowance for the timestamp token, and never drops below the
  8192 bytes reserved before. On the same test case the headroom goes from
  1056 bytes to 15118. If a signature still does not fit, the error now
  names the size instead of being blank.

## [0.3.0] — 2026-12-23

### Security

- Password-based encryption is now **authenticated**. The container moves to
  version 2 and uses AES-GCM instead of AES-CBC with PKCS#7 padding, with the
  header — version, algorithm, salt and nonce — authenticated as associated
  data. Until now a `.enc` file was confidential but malleable: without
  knowing the password, anyone able to modify the file could flip chosen bits
  of the first plaintext block by altering the IV, which travels in the clear,
  and decryption returned the altered content reporting no error. A wrong
  password was also only caught when the padding failed to parse, letting
  about 1 attempt in 256 through — the reason three tests had to be weakened
  in 0.2.5. Both are now certainties rather than probabilities.

### Changed

- **Breaking:** `encrypt --algo` no longer offers `3DES` or `Blowfish`, and
  the matching entries are gone from the Encrypt tab. Both have 64-bit blocks
  and are deprecated. They were never an interoperability feature despite
  what SECURITY.md claimed: no other tool writes a SIGILLUM container, so
  they only ever read files Sigillum itself wrote. Real interoperability is
  in the CMS path, which still accepts 3DES.

- Version 1 containers — including those written with 3DES or Blowfish — are
  still decrypted, so no existing file becomes unreadable. They are never
  written again. Sigillum does **not** warn when opening one: the choice was
  made while no `.enc` written by this software existed outside testing, so
  there was no population of real files to warn about.

- The two unreachable SHA-1 signing paths are gone: the `sha1` branch in the
  signer's hash lookup and the `CKM_SHA1_RSA_PKCS` PKCS#11 mechanism. No
  behaviour changes, because nothing could reach either — PAdES, CAdES and
  XAdES all hardcode SHA-256 and no option exposes a choice. SECURITY.md
  described SHA-1 as "reachable only if explicitly requested", which was
  simply untrue, and has been rewritten to state plainly that Sigillum never
  signs with SHA-1 and to explain why verification still accepts it. The
  short version: signing is broken by a collision, which is practical;
  verifying an existing signature would need a second preimage, which is not.
  Refusing SHA-1 on the verification side would report sound decade-old
  signatures as broken, and in OCSP — where SHA-1 identifies the issuer
  rather than protecting anything — it would disable revocation checking
  against every responder while defending against nothing.

### Added

- Sigillum's own formats are registered with the system, so the file manager
  offers to open them too: the encrypted container, and the `.tsr` and `.tsd`
  timestamps, whose media types are registered with IANA but absent from the
  freedesktop database. The container is matched by its `SIGILLUM` header
  rather than by `*.enc` — an extension no one owns, and one a glob would
  have claimed from every unrelated tool using it — so it is recognised
  whatever the file is called, including with no extension at all, and
  Sigillum opens it in Decrypt rather than guessing from the name.
- Files can be opened with Sigillum from the file manager. The desktop entry
  declares the types it handles and passes the file through, and the
  application routes it by what it is: a signed document opens in Verify, one
  of Sigillum's own encrypted containers in Decrypt, anything else in Sign.
  A `.pdf` or `.xml` is sniffed rather than trusted to its extension, since
  both exist signed and unsigned.
- Release assets carry a GitHub build attestation alongside the existing
  Sigstore bundle, so verifying a download no longer requires cosign:
  `gh attestation verify sigillum_<version>-1_all.deb --repo piuma/sigillum`,
  with no `--certificate-identity` string to paste correctly. Both are kept —
  the attestation is served by GitHub, the cosign bundle travels with the file
  and is checkable by anyone mirroring the packages elsewhere.

### Fixed

- The tests for a wrong password and for altered ciphertext no longer fail at
  random. They asserted that decryption is rejected, which the format cannot
  promise: the SIGILLUM container has no authentication tag, so a wrong
  password is caught only when the garbage it produces breaks the PKCS#7
  padding — about 255 times in 256. They now assert what does hold every
  time, that the original content never comes back, and the odds of the
  rejection itself are covered separately.
- Visible signatures show the holder's name — givenName and surname from the
  certificate — instead of the whole RFC 4514 subject. On an Italian
  qualified certificate the subject runs to four unreadable lines, and the CN
  alone is the fiscal code joined to the certificate serial; neither is any
  use to the person receiving the document.
- The signature-box preview now shows what the PDF will actually say. It was
  drawn by hand and had drifted: it showed the CN where the stamp showed the
  whole subject, and labelled the date with a hardcoded Italian string that
  appeared even in an English interface. Preview and stamp share one
  implementation.
- A logo no longer changes the name in the stamp. With one attached the text
  came from endesive's own toggles, which render the bare CN under labels
  hardcoded in English, so the same certificate was shown differently
  depending on an unrelated option.
- The date in the stamp is the one the signature claims. It came from a
  second clock reading, taken after the one written to the signature
  dictionary's `/M`, so across a minute boundary the two disagreed.
- README: the PyPI instructions now say to install the distribution's GTK
  packages first. `pip install sigillum` on a machine without them tries to
  build PyGObject from source and fails with a `meson` error naming `cairo`
  and never mentioning GTK. Both routes are documented with the exact package
  names, verified in clean Debian and Fedora containers.

## [0.2.5] — 2026-12-15

### Added

- Verification reports the outcome in the vocabulary of ETSI EN 319 102-1 as
  well as in plain words: `TOTAL-PASSED`, `TOTAL-FAILED` or `INDETERMINATE`
  with its sub-indication. The status line gains the indication, `--json`
  gains the matching fields, and the GUI shows it alongside the existing
  verdict. "Indeterminate" is a real and distinct answer — a signature that is
  cryptographically intact but whose trust or revocation state could not be
  established is not the same as one that failed, and conflating the two is
  how a validator misleads people.
- `SECURITY.md`: how to report a vulnerability privately, and what Sigillum
  does and does not guarantee — where trust in the trust lists bottoms out,
  why password encryption protects confidentiality but not integrity, and why
  a verification verdict is not a qualified validation under eIDAS Article 33.
- `CHANGELOG.md`, this file. It is installed as the upstream changelog in the
  `.deb` and as documentation in the `.rpm`, neither of which previously
  shipped it or `README.md`.

### Fixed

- GUI: text containing `&`, `<` or `>` no longer makes the line it appears in
  vanish. Thirteen places built Pango markup by interpolation without
  escaping, and Pango does not reject malformed markup — it logs a warning and
  renders the label *empty*. A certificate under a path like `/home/me/A & B/`
  silently blanked the device line; a TSA URL with a query string blanked the
  timestamp hint; and, worst of it, a verification error quoting a DN blanked
  the error itself — the one line the user most needed to read.

### Changed

- The test suite covers the CLI and the GTK interface, previously the two
  largest untested modules: exit codes, `--json` shapes, the argument parser,
  and the GUI built as real widgets, including signing a document end to end.
  GTK tests are marked `gui` and run in their own CI job under Xvfb.
- Package builds exclude the `gui` tests explicitly. `python3-gi` is a Debian
  build dependency, so those tests were collected during packaging and skipped
  only because a build daemon has no display.

## [0.2.4] — 2026-12-09

### Fixed

- **The PyPI package could not sign at all.** endesive 3.0, published on
  2026-10-31, removed the `timestampurl` argument of `cms.sign()`, and nothing
  in the metadata stopped pip resolving to it, so every PAdES signature raised
  `TypeError`. endesive is now capped below 3.0. The `.deb`, `.rpm` and
  Flatpak builds pinned 2.19.3 and were never affected.
- The PyPI package was missing three dependencies. endesive's bundled
  `PyPDF2_annotate`, `email` and `verify` modules import `attr`, `certifi` and
  `fontTools` without declaring any of them, so a visible PAdES signature died
  on `ModuleNotFoundError`. The distribution packages had carried the
  workaround from the start; it is in `pyproject.toml` now as well.
- Timestamping: when a TSA refuses a request, Sigillum says why — reporting
  the status text the TSA sent — instead of failing with an ASN.1 parse error
  on a rejection it could not read as a token.
- The Italian translation is complete again.

### Added

- Sigillum can tell you when a newer release has been published. It asks the
  GitHub releases API at most once a day and links to the release page. It
  does not try to work out how Sigillum was installed, and the request carries
  no identifier — not a machine id, not a usage counter, not even the running
  version in the User-Agent. Failure is silent. `sigillum version --check`
  asks on demand, `sigillum config set --update-check off` turns it off, and
  `SIGILLUM_NO_UPDATE_CHECK=1` disables it whatever the configuration says.
- Release artefacts are signed. Every `.rpm` and `.deb` attached to a GitHub
  release, and the `SHA256SUMS` file covering them, carry a Sigstore signature
  made by the release workflow itself — no signing key exists in the
  repository or its secrets. PyPI uploads carry PEP 740 attestations.
  `README.md` documents how to verify both.

### Changed

- The timestamp preset for InfoCert has been replaced: that endpoint has been
  dead since the Tinexta merger, so the preset could only ever fail.
- CI runs the test suite, ruff, and the `.rpm`/`.deb` builds on every push
  rather than only at release time. A packaging mistake used to surface with a
  tag already pushed.

### Security

- Trust lists: fetching one over a scheme other than `http`/`https` is
  refused. A `file://` or `ftp://` URL placed in a configuration would
  otherwise have been opened.

## [0.2.3] — 2026-11-27

### Security

- **Signatures are checked for coverage.** A PDF signature commits to the byte
  ranges in its `/ByteRange`, not to the whole file, so bytes appended after
  signing used to verify as fully valid. The appended revision is now walked
  and accepted only when it carries validation data alone — the `/DSS` that
  PAdES-LT legitimately appends.
- **Certificate revocation is checked.** Embedded OCSP responses and CRLs
  (PAdES `/DSS`, CAdES and XAdES `RevocationValues`) were collected at signing
  time and never read back, so a revoked certificate verified as trusted.
  Material carried inside a signature is now validated against the issuing CA
  before it is believed. New `--check-revocation` flag for an opt-in live
  lookup, new `Covered:` and `Revocation:` lines in the report, matching
  fields in `--json`, and indicators in the GUI.

### Fixed

- CAdES: the signed attributes carry `signingTime` as `UTCTime`. It was
  missing entirely, which made Italian verifiers reject the signature as
  non-compliant with Decision (EU) 2015/1506 ([#6]).
- PAdES: the `/M` entry of the signature dictionary uses the `D:` prefix the
  PDF date syntax requires; the date was being written malformed.
- PKCS#11 modules are loaded once and kept for the lifetime of the process.
  Unloading Actalis' CyberMW driver crashed the application with `SIGSEGV` on
  the next token operation, taking auto-detection and signing down with it.

### Added

- Driver detection recognises the Italian electronic identity card (CIE), both
  the official middleware and OpenCIE, and sees host-installed vendor drivers
  from inside the Flatpak sandbox.

### Changed

- Flatpak: application id renamed to `io.github.piuma.sigillum` and the
  runtime bumped, for Flathub submission.

## [0.2.2] — 2026-06-03

### Added

- `sigillum extract`, and an "Extract content…" button in the GUI: recover the
  original document carried inside a `.p7m`, recursing through nested CMS
  layers automatically.
- Sign tab: an explicit CAdES/PAdES/XAdES selector. PAdES is offered only for
  `.pdf` sources, XAdES only for `.xml`, CAdES always.
- Bash and zsh completion scripts, generated with shtab and installed
  alongside the binary.

### Fixed

- Verify: every signer is reported on multi-signed CAdES and XAdES, including
  nested re-enveloping such as `name-signed-signed.p7m`. Only the first was
  shown before.
- Sign and Decrypt accept passwordless PKCS#12 files. Only PKCS#11 tokens
  still require a PIN; symmetric decryption still requires the password.
- CAdES output on an already-`.p7m` source no longer duplicates the extension.

## [0.2.1] — 2026-06-01

### Added

- Published to PyPI; `.deb` and `.rpm` built and released by GitHub Actions on
  every `v*` tag.

## [0.2.0] — 2026-05-28

### Added

- GUI keyboard shortcuts: `Ctrl+Q`/`Ctrl+W` to quit, `Ctrl+1`…`Ctrl+6` to
  switch tab, `Ctrl+,` to open Settings.
- PKCS#11 auto-detection searches extra directories, configurable from
  Settings or with `config set --add-driver`, with a quick-add shortcut inside
  the "Missing token driver" popup.
- Settings tab: prompt to save, discard or cancel when leaving with unsaved
  changes.

### Changed

- Documented the OpenSC limitation on Italian CNS qualified signing
  certificates: the Secure Messaging key lives in the vendor drivers
  (upstream [OpenSC#2782]).

## [0.1.0] — 2026-05-26

Initial release.

### Added

- **Signing** — PAdES (signed PDF), CAdES (`.p7m` enveloping) and XAdES
  (enveloped XML), each at levels B and T. Visible PAdES signatures with a
  preset corner, an optional logo, and mouse-driven box selection on a PDF
  preview.
- **Verification** — separate checks for hash, signature, signer chain,
  timestamp and TSA chain. A manual chain walker handles Italian qualified
  certificates, which lack the `subjectAltName` that
  `cryptography.PolicyBuilder` requires.
- **Standalone RFC 3161 timestamping** — `.tsr` detached evidence and `.tsd`
  (ETSI TS 119 422) envelopes with embedded content.
- **Encryption** — symmetric with a password (AES-256, AES-128, 3DES,
  Blowfish in CBC with PKCS#7 padding and PBKDF2-SHA256), asymmetric to the
  configured device, and asymmetric to an arbitrary PKCS#12 recipient
  (CMS EnvelopedData, `.p7e`).
- **Credentials** — PKCS#12 files and PKCS#11 hardware tokens (YubiKey via
  libykcs11, Bit4id Digital-DNA Key via libbit4xpki, OpenSC for generic
  smartcards, CNS and CIE), with auto-detection of an inserted token and a
  compatible driver, including paths used by Aruba, InfoCamere and Dike
  installations.
- **Multi-country eIDAS support** — national trust lists for any EU/EEA member
  state, discovered dynamically through the EU LOTL with no hardcoded URLs;
  per-country PEM bundles under `$XDG_DATA_HOME/sigillum/trusted/`; primary
  country derived from `$LANG` with an explicit override and a list of
  additional countries to trust. GUI panel in Settings and CLI equivalents
  (`tsl-import --country`, `tsl-list`, `config set --country/--active-countries`).
- TSL XMLDSig signature verification (ETSI TS 119 612) anchored to the EU
  LOTL, supporting RSA-PKCS1v15 and RSA-PSS/MGF1, with background refresh of
  the primary country's list at startup when it is missing or older than 30
  days.
- A full CLI mirroring every GUI operation: `sign`, `verify`, `timestamp`,
  `encrypt`, `decrypt`, `tsl-import`, `tsl-list`, `detect`, `config`, `gui`.
- Settings persisted in `~/.config/sigillum/settings.json` with mode 0600,
  since they may carry the TSA Basic-Auth password.
- Italian translation at 100% coverage, and a bilingual `sigillum(1)` man page
  (English source, Italian through po4a).

[Unreleased]: https://github.com/piuma/sigillum/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/piuma/sigillum/compare/v0.2.5...v0.3.0
[0.2.5]: https://github.com/piuma/sigillum/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/piuma/sigillum/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/piuma/sigillum/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/piuma/sigillum/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/piuma/sigillum/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/piuma/sigillum/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/piuma/sigillum/releases/tag/v0.1.0
[#6]: https://github.com/piuma/sigillum/issues/6
[#9]: https://github.com/piuma/sigillum/issues/9
[OpenSC#2782]: https://github.com/OpenSC/OpenSC/issues/2782
