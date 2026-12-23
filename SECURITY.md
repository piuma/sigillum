# Security Policy

Sigillum creates and validates electronic signatures. A defect here does not
merely crash a program: it can make an invalid signature look valid, or a
valid one look broken. Reports are welcome and taken seriously.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private vulnerability reporting, which is enabled on this
repository:

**https://github.com/piuma/sigillum/security/advisories/new**

It keeps the report, the discussion and the eventual fix in one private place,
and it is what produces the published advisory and the CVE if one is needed.

If you would rather not use GitHub, or the report is sensitive enough that you
want to agree on encryption first, email **danilo@piumalab.org**. English or
Italian, either is fine.

Useful things to include, as far as you have them:

- which version, and how it was installed (PyPI, `.deb`, `.rpm`, Flatpak, source);
- what an attacker gains, and what they need in the first place — a file the
  victim opens, a network position, local access to the account;
- a reproducer. A sample document, a `--json` verification report, or a short
  script is worth more than a description. If the reproducer carries a real
  signature or a real certificate, say so and we will treat it as confidential;
- for a verification bug, what the correct verdict should be and why — a
  reference to the relevant ETSI standard or to another validator's output
  (EU DSS, Dike, Acrobat) helps a lot.

**What to expect.** Sigillum is maintained by one person, in the open, with no
company behind it and no bug bounty. You should get an acknowledgement within
about a week. From there we agree a timeline; the default is a fix and a
release within 90 days of the report, and credit in the advisory and the
changelog unless you would rather stay anonymous. If a problem is being
exploited, or is public already, that timeline shortens.

If you get no answer within two weeks, assume the report went astray — try the
other channel, and failing that open a public issue saying only that you are
trying to make private contact, with no details in it.

## Supported versions

| Version | Supported |
|---|---|
| latest release | yes |
| anything older | no |

The project is young and pre-1.0. Fixes go into the next release from `main`;
there are no maintenance branches and no backports. If you run a distribution
package, a fix reaches you when your distribution rebuilds — check
[the releases page](https://github.com/piuma/sigillum/releases) against the
version you have.

## What Sigillum is, in security terms

Sigillum is a local desktop and command-line application. It has no server, no
accounts, no telemetry, and it never uploads your documents anywhere. It makes
exactly three kinds of outbound request, all of them to endpoints you can see
and change:

- the EU and national **trust lists**, to learn which CAs are qualified;
- the **timestamp authority** you configured, when you sign at level T or
  above, or ask for a standalone timestamp;
- **GitHub's releases API**, at most once a day, to tell you a newer version
  exists. It carries no identifier we could use to count or recognise you —
  no machine id, no counter, and not even the running version: the
  User-Agent is the bare string `sigillum`. As with any HTTP request, GitHub
  still sees your IP address and the time; if that matters to you,
  `sigillum config set --update-check off` or `SIGILLUM_NO_UPDATE_CHECK=1`
  stops it entirely.

Everything else — signing, verifying, encrypting — happens on your machine.

## Known properties and limits

These are design decisions and documented limitations, not undisclosed bugs.
They are listed so you can judge whether Sigillum fits your threat model, and
so you do not spend time reporting what we already know. **If you can show that
one of them is worse than described here, that is a vulnerability — please
report it.**

### Where trust in the trust lists bottoms out

A national trust list (TSL) is fetched over HTTPS and its enveloped XMLDSig is
verified (ETSI TS 119 612) against the signing certificates published for that
country *in the EU List of Trusted Lists* (LOTL). So a national list cannot be
swapped out by anyone who does not hold the country's TSL signing key.

The LOTL itself, however, is trusted because it came over HTTPS from
`ec.europa.eu` — **its own signature is not checked**. The chain therefore
bottoms out in the web PKI and in that host, rather than in the LOTL signing
certificates published in the Official Journal of the EU. Anyone who can
produce a valid certificate for `ec.europa.eu` and intercept the connection
could substitute the whole set of trust anchors. Pinning the Official Journal
certificates is the obvious hardening step and is not done yet.

Trust lists are also refreshed in the background when they are missing or more
than 30 days old, so a list can be in use for up to a month after a CA's status
changed at the source.

### Password-based encryption is authenticated (since 0.3.0)

`sigillum encrypt --password` writes AES-GCM with a key derived using
PBKDF2-HMAC-SHA256 at 600,000 iterations (NIST SP 800-132). The container
header — version, algorithm, salt and nonce — is passed to GCM as associated
data, so the tag covers it too: neither the content nor what the file claims
to be can be altered without detection.

The nonce is 96 random bits. That is safe here because the PBKDF2 salt is
fresh for every file, so the key is fresh for every file, and the nonce reuse
that breaks GCM catastrophically cannot be reached by encrypting twice with
the same password.

A wrong password now fails the tag, so the "wrong password" message is proof
rather than a heuristic.

#### Files written before 0.3.0 are not

Version 1 containers — AES, 3DES or Blowfish in CBC with PKCS#7 padding —
are still read, so nothing you encrypted becomes unreadable. They carry the
old limitation and Sigillum **does not warn you** when it opens one:

- a modified v1 `.enc` is not reliably rejected. Decryption fails only if the
  corruption happens to break the PKCS#7 padding, which a random change does
  with probability about 255/256 — and *not at all* if the attacker is
  deliberate. The ciphertext is malleable: an attacker who knows the plaintext
  can flip chosen bits of it without knowing the password;
- a wrong password is detected the same way, so roughly 1 attempt in 256 gets
  past the check.

The silence is deliberate. It was decided when no `.enc` written by this
software existed outside testing, so there was no population of real files to
warn about. If you have v1 files you care about, decrypt and re-encrypt them:
there is no way to tell from the outside whether one has been altered.

3DES and Blowfish are gone from the menu. Both have 64-bit blocks, both are
deprecated, and — contrary to what this document said before 0.3.0 — they
were never an interoperability feature: no other tool writes a SIGILLUM
container, so they only ever read files Sigillum itself had written. The CMS
path below is where real interoperability lives, and it still accepts 3DES.

If you need to prove a file arrived unaltered *and who sent it*, *sign* it.
Authenticated encryption shows that whoever held the password produced the
file; it does not identify them.

### CMS encryption uses RSAES-PKCS1-v1.5 key wrapping

Asymmetric encryption (`.p7e`, RFC 5652 EnvelopedData) wraps the AES session
key with RSAES-PKCS1-v1.5, because that is what Aruba Sign, Dike and
InfoCamere produce and accept. That padding is vulnerable to Bleichenbacher's
attack *where an attacker can submit many ciphertexts and observe whether each
decrypts* — an oracle Sigillum does not expose, since decryption is a one-shot
local operation on a file the user chose. If you embed this code somewhere
that does answer repeated decryption queries, that reasoning no longer holds.

### Signing and hash algorithms

**Sigillum never signs with SHA-1.** All three signing paths — PAdES, CAdES
and XAdES — use SHA-256, and there is no option, flag or setting that
changes this. An earlier version of this section claimed SHA-1 was
"reachable only if explicitly requested"; that was wrong, because nothing
could request it, and the two unreachable code paths behind the claim have
since been removed.

**Verification still accepts SHA-1, deliberately.** The two cases are not
symmetric, and the asymmetry is the whole point:

- *Signing* is where SHA-1 is genuinely broken. The attacker prepares two
  documents together and gets one of them signed; a **collision** is enough,
  and chosen-prefix collisions have been practical since 2020. SHA-1 is also
  not acceptable for a qualified signature under ETSI TS 119 312.
- *Verifying* an old signature would require a **second preimage** — a
  different document matching an existing hash — which nobody knows how to
  produce. Refusing here would report a decade-old, mathematically sound
  signature as broken, which is a false answer, not a safe one.

SHA-1 therefore remains accepted when reading XAdES signatures signed with
`rsa-sha1`, RFC 3161 timestamps whose `message_imprint` uses it, and Trusted
Lists still published with SHA-1 digests.

One of these is not a security use at all. In an OCSP response, the CertID's
`issuerNameHash` and `issuerKeyHash` are **identifiers**, not protection:
they say which CA the response is about, because serial numbers are unique
only per issuer. RFC 5019 prescribes SHA-1 for them and essentially every
responder complies, so refusing it would disable revocation checking
everywhere while defending against nothing — the response's authenticity is
established by the responder's signature, which is checked separately.
Sigillum sends its own OCSP requests with SHA-256; it accepts SHA-1 CertIDs
in responses embedded in signatures produced by other tools.

Known gap: a verification result does not yet report *which* algorithm was
used, so a caller cannot distinguish a SHA-256 signature from a SHA-1 one
that is valid but would not meet today's requirements. The EU DSS validator
handles this by downgrading rather than refusing
(`INDETERMINATE` / `CRYPTO_CONSTRAINTS_FAILURE`); Sigillum does not yet
report the distinction at all.

### What verification does and does not tell you

Verification checks the document hash, the signature, the signer's chain
against the trust store, the timestamp and the TSA chain; it checks that the
signature actually *covers* the bytes you are looking at, and it checks
revocation from the OCSP responses and CRLs embedded in the signature,
validating that material against the issuing CA before believing it. Live
revocation lookups are opt-in with `--check-revocation`.

What it is not: Sigillum is **not a qualified validation service** under
Article 33 of eIDAS, and its verdict carries no legal weight. For a signature
that matters, confirm with the validation service of the relevant trust
provider or with the EU DSS demonstration validator.

### Secrets on your machine

Token PINs and PKCS#12 passwords are **never written to disk**.
`~/.config/sigillum/settings.json` is created with mode 0600 because it may
hold the TSA HTTP Basic-Auth password, which is stored in cleartext — anything
able to read your home directory reads that password.

The `SIGILLUM_PIN`, `SIGILLUM_PASSWORD` and `SIGILLUM_TSA_PASSWORD` variables
exist for scripting. A process environment is readable by the same user and
may reach your shell history and process listings; prefer the interactive
prompt for anything you care about.

Sigillum assumes your user account is not already compromised. It offers no
defence against someone who can read your memory, patch the installed package,
or replace a PKCS#11 driver.

### Out of scope

- **Vendor PKCS#11 middleware and the tokens themselves.** Crashes or flaws
  inside a vendor driver belong to that vendor. Tell us anyway if Sigillum can
  work around one.
- **Dependencies** (`cryptography`, `endesive`, `PyKCS11`, `lxml`, `requests`).
  Report upstream; tell us too, so we can pin or patch. We have capped
  dependencies before for exactly this reason.
- **Malformed input that merely crashes** the CLI or the GUI without producing
  a wrong verdict or leaking anything. Still a bug worth a normal issue — just
  not a security one.

## Verifying what you install

Every release asset, and the `SHA256SUMS` file listing them, carries a keyless
Sigstore signature made by this repository's release workflow; there is no
signing key in the repository or its secrets to steal. Releases from v0.2.6
also carry a GitHub build attestation, so `gh attestation verify <file>
--repo piuma/sigillum` is enough and there is no identity string to get right.
PyPI packages carry PEP 740 attestations. The commands are in
[README.md](README.md#verifying-what-you-downloaded) — worth running, since
the point of this program is knowing what a signature proves.
