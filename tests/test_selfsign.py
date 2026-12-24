# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Locally generated credentials: useful enough to sign, never trusted by default.

The generator exists so Sigillum can be tried without a smart card — without
one, the whole signing half of the application is unreachable. These tests pin
the two properties that make that safe to offer: what it produces really does
sign, and it is never mistaken for a qualified certificate.
"""
from __future__ import annotations

import stat
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography import x509
from fixtures import make_minimal_pdf

from sigillum.core.credentials import FileProvider
from sigillum.core.selfsign import (
    TEST_CA_CN,
    TEST_SIGNER_CN,
    generate_chain,
    write_test_credential,
)
from sigillum.core.signer import PAdESSigner, SignatureLevel, SignOptions
from sigillum.core.verifier import PAdESVerifier

PASSWORD = "prova"


def _sign_a_pdf(tmp: Path) -> tuple[Path, Path, x509.Certificate]:
    """Generate a credential, sign a PDF with it, return the pieces."""
    p12_path, ca_path = write_test_credential(tmp, PASSWORD)
    pdf = tmp / "doc.pdf"
    pdf.write_bytes(make_minimal_pdf())
    signed = tmp / "signed.pdf"

    provider = FileProvider(p12_path)
    try:
        cred = provider.unlock(p12_path, PASSWORD)
        PAdESSigner().sign(pdf, signed, cred, SignOptions(level=SignatureLevel.B))
    finally:
        provider.close()
    ca_cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
    return signed, ca_path, ca_cert


def test_the_generated_credential_can_actually_sign():
    """A credential nobody can sign with would be a worse welcome than none."""
    with tempfile.TemporaryDirectory() as td:
        signed, _ca_path, _ca = _sign_a_pdf(Path(td))
        result = PAdESVerifier().verify(signed)
        assert len(result.signers) == 1
        s = result.signers[0]
        assert s.hash_valid is True
        assert s.signature_valid is True, f"errori: {s.errors}"


def test_it_is_never_trusted_on_its_own():
    """The safety property: a self-issued chain must not look qualified.

    Nothing in the interface has to enforce this — the certificate chains to
    a CA that exists only on this machine, so no trust store contains it.
    """
    with tempfile.TemporaryDirectory() as td:
        signed, _ca_path, _ca = _sign_a_pdf(Path(td))
        s = PAdESVerifier().verify(signed).signers[0]
        assert s.cert_trusted is False


def test_adding_the_ca_is_what_makes_it_trusted():
    """The CA file is written beside the .p12 precisely so this is reachable.

    Without it the user can only ever see "not trusted" and cannot tell a
    working setup from a broken one.
    """
    with tempfile.TemporaryDirectory() as td:
        signed, _ca_path, ca_cert = _sign_a_pdf(Path(td))
        s = PAdESVerifier(trusted_certs=[ca_cert]).verify(signed).signers[0]
        assert s.cert_trusted is True, f"errori: {s.errors}"


def test_the_warning_travels_inside_the_certificate():
    """The DN is the only label that reaches whoever receives the signature.

    A dialog is seen once, by the person generating the thing. This string
    is in the verification output of every tool that opens the file.
    """
    with tempfile.TemporaryDirectory() as td:
        signed, _ca_path, _ca = _sign_a_pdf(Path(td))
        s = PAdESVerifier().verify(signed).signers[0]
        assert "NOT A QUALIFIED CERTIFICATE" in s.subject.upper(), (
            f"il DN non avverte chi riceve la firma: {s.subject!r}"
        )


def test_the_loud_names_are_the_default():
    """Callers must opt *out* of the warning, never forget to opt in."""
    chain = generate_chain()
    assert TEST_SIGNER_CN in chain.signer_cert.subject.rfc4514_string()
    assert TEST_CA_CN in chain.ca_cert.subject.rfc4514_string()


def test_the_private_key_is_not_written_world_readable():
    """The .p12 holds a private key; it is created 0600, not narrowed after."""
    with tempfile.TemporaryDirectory() as td:
        p12_path, _ca = write_test_credential(Path(td), PASSWORD)
        mode = stat.S_IMODE(p12_path.stat().st_mode)
        assert mode & (stat.S_IRWXG | stat.S_IRWXO) == 0, (
            f"la chiave privata è leggibile da altri: {oct(mode)}"
        )


def test_the_ca_file_is_a_usable_pem():
    """It is handed to 'Additional trusted CA (.pem)', which must parse it."""
    with tempfile.TemporaryDirectory() as td:
        _p12, ca_path = write_test_credential(Path(td), PASSWORD)
        pem = ca_path.read_bytes()
        assert pem.startswith(b"-----BEGIN CERTIFICATE-----")
        ca = x509.load_pem_x509_certificate(pem)
        basic = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        assert basic.ca is True


def test_a_wrong_password_does_not_open_it():
    with tempfile.TemporaryDirectory() as td:
        p12_path, _ca = write_test_credential(Path(td), PASSWORD)
        provider = FileProvider(p12_path)
        try:
            with pytest.raises(Exception):  # noqa: B017 — any refusal will do
                provider.unlock(p12_path, PASSWORD + "sbagliata")
        finally:
            provider.close()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
