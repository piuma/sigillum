# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""File encryption: symmetric (password) and asymmetric (certificate).

Four modes are supported:

  1. **Symmetric AES-256-GCM + PBKDF2-SHA256** — the default password-based
     mode. Output container starts with magic `SIGILLUM` followed by version,
     algorithm name, salt, nonce, then ciphertext with the GCM tag appended.
     The whole header is authenticated as associated data, so neither the
     content nor what the file claims to be can be altered undetected.
  2. **Symmetric with selectable algorithm** (AES-128-GCM) — same container,
     shorter key.

Container version 1 (AES/3DES/Blowfish in CBC with PKCS#7 padding) is still
read, so files written by Sigillum 0.2.x keep opening, but it is never
written again. It offered confidentiality without authentication: a v1 file
is malleable, and a wrong password is only caught when the padding happens
not to parse — about 255 times out of 256. See SECURITY.md.
  3. **Asymmetric with a recipient certificate** — produces a CMS
     `EnvelopedData` (RFC 5652) saved as `.p7e`. The content is encrypted
     with a one-shot AES-256-CBC session key; the session key is wrapped
     under the recipient's RSA public key with RSAES-PKCS1-v1.5.
  4. **Asymmetric with a PKCS#12 file** — same envelope structure; the
     recipient cert is loaded from the `.p12`.

Decryption auto-detects the format from the input bytes:

  - leading `SIGILLUM` magic  → symmetric
  - CMS ContentInfo wrapping `enveloped_data` → asymmetric

Asymmetric decryption can use either a software private key (PKCS#12 file)
or a hardware token via PKCS#11 (the `SigningCredential.hsm` path provides
`rsa_decrypt()`).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal

from asn1crypto import cms
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# TripleDES is being moved to a "decrepit" namespace in cryptography 48+.
# Nothing offers it any more; it is imported only to open version 1
# containers that were written with it, so import it tolerantly.
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES as _TripleDES
except ImportError:
    _TripleDES = algorithms.TripleDES  # type: ignore[attr-defined]
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from ..i18n import _
from .credentials import SigningCredential

# ---------------------------------------------------------------------------
# Symmetric cipher catalog
# ---------------------------------------------------------------------------

# Symmetric algorithm names are deliberately stable strings: they're written
# verbatim into the SIGILLUM container header. Adding a new entry preserves
# backwards-compat as long as existing names keep their semantics.
SymmetricName = Literal["AES-256", "AES-128"]

# Key size in bytes for each algorithm offered for *writing*. Both are AES-GCM:
# the mode is not part of the name because version 2 of the container has no
# other mode, and the version byte already says so.
_AEAD_KEY_SIZES: dict[str, int] = {
    "AES-256": 32,
    "AES-128": 16,
}

SYMMETRIC_NAMES: tuple[str, ...] = tuple(_AEAD_KEY_SIZES.keys())


@dataclass(frozen=True)
class _SymSpec:
    key_size: int   # bytes
    block_size: int  # bytes (== IV size in CBC mode)
    factory: type   # cryptography.hazmat.primitives.ciphers.algorithms.*


# Version 1 of the container: CBC, read-only. 3DES and Blowfish were offered
# here and are gone from the menu — both have 64-bit blocks, both are
# deprecated, and neither ever had a test naming it. They stay listed only so
# that a file somebody already encrypted still opens.
_LEGACY_CBC: dict[str, _SymSpec] = {
    "AES-256": _SymSpec(32, 16, algorithms.AES),
    "AES-128": _SymSpec(16, 16, algorithms.AES),
    "3DES":    _SymSpec(24, 8, _TripleDES),
    # Blowfish accepts 4–56 byte keys; 16 (128-bit) is a safe middle ground.
    "Blowfish": _SymSpec(16, 8, algorithms.Blowfish),
}


# PBKDF2-SHA256 iterations. NIST SP 800-132 (2024) recommends ≥ 600k for
# password hashing with HMAC-SHA-256 on modern hardware.
_PBKDF2_ITERATIONS = 600_000
_SALT_SIZE = 16

# 96 bits, the size GCM is specified for. Drawing it at random is safe here
# for a reason worth stating: the PBKDF2 salt is fresh for every file, so the
# key is fresh for every file, so the nonce reuse that breaks GCM catastrophi-
# cally cannot be reached by encrypting twice with the same password.
_NONCE_SIZE = 12

_MAGIC = b"SIGILLUM"
_FORMAT_VERSION = 2          # what we write
_FORMAT_VERSION_CBC = 1      # what we still read


# ---------------------------------------------------------------------------
# Symmetric (password-based)
# ---------------------------------------------------------------------------

def _derive_key(password: str, salt: bytes, key_size: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=key_size,
        salt=salt,
        iterations=_PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_symmetric(
    plaintext: bytes,
    password: str,
    algorithm: SymmetricName = "AES-256",
) -> bytes:
    """Encrypt `plaintext` with `password`. Return the SIGILLUM container."""
    if algorithm not in _AEAD_KEY_SIZES:
        raise ValueError(
            _("unsupported algorithm: {algo!r}. Valid: {valid}").format(
                algo=algorithm, valid=", ".join(SYMMETRIC_NAMES)
            )
        )
    key_size = _AEAD_KEY_SIZES[algorithm]

    algo_bytes = algorithm.encode("ascii")
    if len(algo_bytes) > 255:
        raise ValueError(_("algorithm name too long"))

    salt = os.urandom(_SALT_SIZE)
    nonce = os.urandom(_NONCE_SIZE)
    key = _derive_key(password, salt, key_size)

    # The header is passed to GCM as associated data, so the tag covers the
    # version, the algorithm name, the salt and the nonce as well as the
    # content. Without this an attacker could not read or rewrite the file,
    # but could still alter what it claims to be.
    header = (
        _MAGIC
        + bytes([_FORMAT_VERSION])
        + bytes([len(algo_bytes)])
        + algo_bytes
        + salt
        + nonce
    )
    return header + AESGCM(key).encrypt(nonce, plaintext, header)


def decrypt_symmetric(blob: bytes, password: str) -> bytes:
    """Inverse of `encrypt_symmetric`. Raises ValueError on bad input."""
    if not blob.startswith(_MAGIC):
        raise ValueError(_("SIGILLUM header missing or file is not symmetric"))
    pos = len(_MAGIC)
    version = blob[pos]
    pos += 1
    if version not in (_FORMAT_VERSION, _FORMAT_VERSION_CBC):
        raise ValueError(_("unsupported format version: {version}").format(version=version))
    algo_len = blob[pos]
    pos += 1
    algorithm = blob[pos:pos + algo_len].decode("ascii")
    pos += algo_len

    if version == _FORMAT_VERSION_CBC:
        return _decrypt_v1_cbc(blob, pos, algorithm, password)

    if algorithm not in _AEAD_KEY_SIZES:
        raise ValueError(_("unknown algorithm: {algo!r}").format(algo=algorithm))
    salt = blob[pos:pos + _SALT_SIZE]
    pos += _SALT_SIZE
    nonce = blob[pos:pos + _NONCE_SIZE]
    pos += _NONCE_SIZE
    # The associated data is the header exactly as it was written, so an edit
    # anywhere in it — version, algorithm, salt, nonce — fails the tag too.
    header, ct = blob[:pos], blob[pos:]

    key = _derive_key(password, salt, _AEAD_KEY_SIZES[algorithm])
    try:
        return AESGCM(key).decrypt(nonce, ct, header)
    except InvalidTag as ex:
        # Unlike the v1 path below this is certain: a wrong password or a
        # single altered byte fails here, it does not slip through 1 try in
        # 256 the way a padding check does.
        raise ValueError(_("wrong password or tampered content")) from ex


def _decrypt_v1_cbc(blob: bytes, pos: int, algorithm: str, password: str) -> bytes:
    """Read a version 1 container: CBC with PKCS#7 padding, unauthenticated.

    Kept so that files written by Sigillum 0.2.x still open, and deliberately
    silent about the format. That was decided when no `.enc` written by this
    software existed outside testing, so there was no population to warn.

    What this path cannot do is tell content from forgery: a wrong password
    is caught only when the padding happens not to parse, and a deliberate
    change is not caught at all.
    """
    if algorithm not in _LEGACY_CBC:
        raise ValueError(_("unknown algorithm: {algo!r}").format(algo=algorithm))
    spec = _LEGACY_CBC[algorithm]
    salt = blob[pos:pos + _SALT_SIZE]
    pos += _SALT_SIZE
    iv = blob[pos:pos + spec.block_size]
    pos += spec.block_size
    ct = blob[pos:]

    key = _derive_key(password, salt, spec.key_size)
    dec = Cipher(spec.factory(key), modes.CBC(iv)).decryptor()
    try:
        padded = dec.update(ct) + dec.finalize()
        unpadder = padding.PKCS7(spec.block_size * 8).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as ex:
        # PKCS7 unpadder raises on bad padding — typical sign of wrong password
        # or tampered ciphertext. Re-raise with a friendlier message.
        raise ValueError(_("wrong password or tampered content")) from ex


# ---------------------------------------------------------------------------
# Asymmetric (CMS EnvelopedData)
# ---------------------------------------------------------------------------

def encrypt_asymmetric(
    plaintext: bytes,
    recipient_cert: x509.Certificate,
) -> bytes:
    """Build a CMS `EnvelopedData` (RFC 5652) blob — what a `.p7e` contains.

    The content is encrypted with a one-shot AES-256-CBC session key; the
    session key is wrapped under the recipient's RSA public key with
    RSAES-PKCS1-v1.5 (the most widely interoperable mode for Italian
    qualified certs, even older ones that don't advertise OAEP support).
    """
    pub = recipient_cert.public_key()

    # Content encryption (AES-256-CBC + PKCS#7)
    session_key = os.urandom(32)
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(session_key), modes.CBC(iv)).encryptor()
    encrypted_content = enc.update(padded) + enc.finalize()

    # Session-key wrap
    encrypted_session_key = pub.encrypt(session_key, asym_padding.PKCS1v15())

    # Build the CMS RecipientIdentifier from the cert's issuer + serial.
    cert_der = recipient_cert.public_bytes(serialization.Encoding.DER)
    asn1_cert = asn1_x509.Certificate.load(cert_der)

    enveloped = cms.EnvelopedData({
        "version": "v0",  # no originatorInfo, no unprotectedAttrs
        "recipient_infos": cms.RecipientInfos([
            cms.RecipientInfo(
                name="ktri",
                value=cms.KeyTransRecipientInfo({
                    "version": "v0",
                    "rid": cms.RecipientIdentifier(
                        name="issuer_and_serial_number",
                        value=cms.IssuerAndSerialNumber({
                            "issuer": asn1_cert.issuer,
                            "serial_number": asn1_cert.serial_number,
                        }),
                    ),
                    "key_encryption_algorithm": cms.KeyEncryptionAlgorithm({
                        "algorithm": "rsaes_pkcs1v15",
                    }),
                    "encrypted_key": encrypted_session_key,
                }),
            ),
        ]),
        "encrypted_content_info": cms.EncryptedContentInfo({
            "content_type": "data",
            "content_encryption_algorithm": cms.EncryptionAlgorithm({
                "algorithm": "aes256_cbc",
                "parameters": iv,
            }),
            "encrypted_content": encrypted_content,
        }),
    })
    return cms.ContentInfo({
        "content_type": "enveloped_data",
        "content": enveloped,
    }).dump()


def decrypt_asymmetric(blob: bytes, credential: SigningCredential) -> bytes:
    """Decrypt a CMS EnvelopedData using the credential's private key.

    The credential may be backed either by a software private key (PKCS#12
    file via `FileProvider`) or by a hardware token via PKCS#11 (`hsm`
    field set by `PKCS11Provider`).
    """
    ci = cms.ContentInfo.load(blob)
    if ci["content_type"].native != "enveloped_data":
        raise ValueError(
            _("not an EnvelopedData file (content_type={ct!r})").format(
                ct=ci["content_type"].native
            )
        )
    enveloped: cms.EnvelopedData = ci["content"]

    # Match a recipient against our certificate (by issuer + serial).
    our_serial = credential.certificate.serial_number
    cert_der = credential.certificate.public_bytes(serialization.Encoding.DER)
    our_issuer = asn1_x509.Certificate.load(cert_der).issuer

    encrypted_key: bytes | None = None
    for ri in enveloped["recipient_infos"]:
        if ri.name != "ktri":
            continue
        ktri: cms.KeyTransRecipientInfo = ri.chosen
        rid = ktri["rid"]
        if rid.name != "issuer_and_serial_number":
            # We don't handle SubjectKeyIdentifier RIDs in v1.
            continue
        ias = rid.chosen
        if ias["serial_number"].native == our_serial and ias["issuer"] == our_issuer:
            encrypted_key = ktri["encrypted_key"].native
            break
    if encrypted_key is None:
        raise ValueError(_(
            "the file is not encrypted for the configured certificate "
            "(no matching recipient)"
        ))

    # Unwrap the session key.
    if credential.hsm is not None and hasattr(credential.hsm, "rsa_decrypt"):
        session_key = credential.hsm.rsa_decrypt(encrypted_key)
    elif credential.private_key is not None:
        session_key = credential.private_key.decrypt(
            encrypted_key, asym_padding.PKCS1v15(),
        )
    else:
        raise ValueError(_("credential has no usable private key"))

    # Decrypt the content.
    eci = enveloped["encrypted_content_info"]
    algo_name = eci["content_encryption_algorithm"]["algorithm"].native
    iv = eci["content_encryption_algorithm"]["parameters"].native
    ct = eci["encrypted_content"].native

    if algo_name in ("aes256_cbc", "aes128_cbc", "aes192_cbc"):
        cipher = Cipher(algorithms.AES(session_key), modes.CBC(iv))
        block_bits = 128
    elif algo_name in ("tripledes_3key", "des_ede3_cbc"):
        cipher = Cipher(algorithms.TripleDES(session_key), modes.CBC(iv))
        block_bits = 64
    else:
        raise ValueError(
            _("unsupported content encryption algorithm: {algo}").format(algo=algo_name)
        )

    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(block_bits).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# ---------------------------------------------------------------------------
# Format auto-detection
# ---------------------------------------------------------------------------

EncryptionFormat = Literal["symmetric", "asymmetric", "unknown"]


def detect_format(blob: bytes) -> EncryptionFormat:
    """Cheaply guess the encryption format of a blob without decrypting it."""
    if blob.startswith(_MAGIC):
        return "symmetric"
    # CMS ContentInfo starts with SEQUENCE tag 0x30. Try to parse the OID.
    if blob[:1] == b"\x30":
        try:
            ci = cms.ContentInfo.load(blob, strict=False)
            if ci["content_type"].native == "enveloped_data":
                return "asymmetric"
        except Exception:  # noqa: BLE001
            pass
    return "unknown"
