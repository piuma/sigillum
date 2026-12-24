# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Locally generated credentials, for trying Sigillum without a smart card.

Without a card or a real PKCS#12, the whole signing half of Sigillum is
unreachable: you can verify other people's files and nothing else. This
module builds a throwaway CA and a signing certificate under it, so the
signing flow can be exercised end to end.

**What this produces is not a qualified certificate and never can be.** It
chains to a CA that exists only on this machine, so `cert_trusted` is False
for every signature made with it until the user deliberately adds the CA to
their trust store. That is the correct outcome and is not a limitation to
be worked around.

The defence against someone mistaking one of these for the real thing is the
subject name, not the interface: `TEST_SIGNER_CN` travels inside the
certificate, so it shows up in the verification output, in the visible PAdES
stamp, and in whatever other tool opens the file. A warning in a dialog is
seen only by the person generating it; the DN is seen by everyone who
receives the signature.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

# Loud on purpose, and in English on purpose: these strings end up inside a
# document that may be opened by someone who does not share the signer's
# language or know what Sigillum is.
TEST_SIGNER_CN = "SIGILLUM TEST - NOT A QUALIFIED CERTIFICATE"
TEST_CA_CN = "SIGILLUM TEST CA - NOT A REAL AUTHORITY"
TEST_ORGANIZATION = "Sigillum Test (self-generated)"


@dataclass
class GeneratedChain:
    """A self-signed CA and the signing certificate it issued."""
    ca_key: rsa.RSAPrivateKey
    ca_cert: x509.Certificate
    signer_key: rsa.RSAPrivateKey
    signer_cert: x509.Certificate


def generate_chain(
    *,
    common_name: str = TEST_SIGNER_CN,
    ca_common_name: str = TEST_CA_CN,
    organization: str = TEST_ORGANIZATION,
    country: str = "IT",
    email: str = "signer@sigillum.test",
    valid_days: int = 365,
    key_size: int = 2048,
) -> GeneratedChain:
    """Build a 2-level chain: self-signed CA -> leaf signing certificate.

    The leaf carries the extensions `cryptography`'s X.509 path validator
    requires (SKI, AKI, KeyUsage, ExtendedKeyUsage, SAN), so it verifies
    successfully once the CA is in the trust store. Without the SAN,
    `build_client_verifier()` — which endesive uses — rejects the chain even
    with a trusted CA, which is the kind of failure that looks like a bug in
    the signature rather than a missing extension.
    """
    now = datetime.now(UTC)

    # --- CA ---
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, ca_common_name),
    ])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=max(valid_days * 2, 730)))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    # --- Leaf signer ---
    signer_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    signer_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    signer_cert = (
        x509.CertificateBuilder()
        .subject_name(signer_name)
        .issuer_name(ca_name)
        .public_key(signer_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(signer_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    return GeneratedChain(ca_key=ca_key, ca_cert=ca_cert,
                          signer_key=signer_key, signer_cert=signer_cert)


def chain_to_pkcs12(chain: GeneratedChain, password: str,
                    friendly_name: bytes = b"sigillum-test") -> bytes:
    """Serialize the leaf key + certificate + issuing CA into a PKCS#12 blob."""
    return pkcs12.serialize_key_and_certificates(
        name=friendly_name,
        key=chain.signer_key,
        cert=chain.signer_cert,
        cas=[chain.ca_cert],
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode()),
    )


def ca_to_pem(chain: GeneratedChain) -> bytes:
    """The CA certificate alone, ready for `Additional trusted CA (.pem)`."""
    return chain.ca_cert.public_bytes(serialization.Encoding.PEM)


def write_test_credential(
    directory: Path,
    password: str,
    *,
    basename: str = "sigillum-test",
    **chain_kwargs,
) -> tuple[Path, Path]:
    """Write the PKCS#12 and the CA certificate, returning both paths.

    The CA is written beside the .p12 rather than kept in memory because it
    is what makes the generated credential useful: added under *Additional
    trusted CA* it lets the whole flow be seen through to a trusted verdict,
    instead of stopping at "not trusted" forever. Adding it stays the user's
    decision — a signing tool should not quietly extend its own trust store.
    """
    directory = Path(directory)
    chain = generate_chain(**chain_kwargs)

    p12_path = directory / f"{basename}.p12"
    ca_path = directory / f"{basename}-ca.pem"

    # The PKCS#12 holds a private key: create it unreadable by others rather
    # than writing it world-readable and narrowing afterwards.
    fd = os.open(p12_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(chain_to_pkcs12(chain, password))
    ca_path.write_bytes(ca_to_pem(chain))
    return p12_path, ca_path
