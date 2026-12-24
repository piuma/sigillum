# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Test live: firma livello T contro FreeTSA per PAdES e CAdES.

Richiede rete (https://freetsa.org/tsr). Salta in modo silenzioso se la TSA
non è raggiungibile in pochi secondi — non è una regressione del codice nostro.
"""
from __future__ import annotations

import pytest

pytestmark = pytest.mark.network

import sys
import tempfile
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fixtures import (
    make_minimal_pdf,
    make_p12_from_chain,
    make_test_chain,
    require_working_tsa,
)

from sigillum.core.credentials import FileProvider
from sigillum.core.signer import (
    CAdESSigner,
    PAdESSigner,
    SignatureLevel,
    SignOptions,
)
from sigillum.core.verifier import CAdESVerifier, PAdESVerifier

TSA_URL = "https://freetsa.org/tsr"
FREETSA_CA_URL = "https://freetsa.org/files/cacert.pem"


def _fetch_freetsa_ca() -> list[x509.Certificate]:
    """Download FreeTSA root CA to seed the TSA trust store for this test."""
    with urllib.request.urlopen(FREETSA_CA_URL, timeout=10) as r:
        return list(x509.load_pem_x509_certificates(r.read()))


def _make_credential(tmp: Path):
    chain = make_test_chain()
    p12_path = tmp / "test.p12"
    p12_path.write_bytes(make_p12_from_chain(chain, password="test"))
    cred = FileProvider(p12_path).unlock(str(p12_path), "test")
    return cred, chain


def test_pades_level_t_with_freetsa():
    require_working_tsa(TSA_URL)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cred, chain = _make_credential(tmp)
        pdf_path = tmp / "sample.pdf"
        pdf_path.write_bytes(make_minimal_pdf())
        signed_path = tmp / "sample-signed.pdf"

        before = datetime.now(UTC)
        PAdESSigner().sign(
            input_path=pdf_path,
            output_path=signed_path,
            credential=cred,
            options=SignOptions(level=SignatureLevel.T, tsa_url=TSA_URL),
        )
        after = datetime.now(UTC)

        tsa_roots = _fetch_freetsa_ca()
        result = PAdESVerifier(
            trusted_certs=[chain.ca_cert], tsa_trusted_certs=tsa_roots,
        ).verify(signed_path)
        s = result.signers[0]
        assert s.hash_valid is True
        assert s.signature_valid is True
        assert s.timestamp is not None, "SignerInfo.timestamp non popolato"
        # Tolleranza ampia: gen_time può precedere/seguire la finestra locale
        # per via di drift NTP e ritardo di rete.
        assert s.timestamp.tzinfo is not None
        delta_before = (s.timestamp - before).total_seconds()
        delta_after = (after - s.timestamp).total_seconds()
        assert delta_before >= -300 and delta_after >= -300, (
            f"timestamp fuori finestra: {s.timestamp} (sign window [{before}, {after}])"
        )
        assert s.timestamp_trusted is True, (
            f"TSA non fidata: {s.errors} (tsa_subject={s.tsa_subject!r})"
        )
        assert "freetsa" in s.tsa_subject.lower(), s.tsa_subject
        print(
            f"OK PAdES-T: gen_time={s.timestamp.isoformat()} "
            f"tsa={s.tsa_subject!r} trusted={s.timestamp_trusted}"
        )


def test_cades_level_t_with_freetsa():
    require_working_tsa(TSA_URL)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cred, chain = _make_credential(tmp)
        src = tmp / "doc.txt"
        src.write_bytes(b"Documento CAdES-T\n")
        p7m = tmp / "doc.txt.p7m"

        before = datetime.now(UTC)
        CAdESSigner().sign(
            input_path=src,
            output_path=p7m,
            credential=cred,
            options=SignOptions(level=SignatureLevel.T, tsa_url=TSA_URL),
        )
        after = datetime.now(UTC)

        tsa_roots = _fetch_freetsa_ca()
        result = CAdESVerifier(
            trusted_certs=[chain.ca_cert], tsa_trusted_certs=tsa_roots,
        ).verify(p7m)
        s = result.signers[0]
        assert s.hash_valid is True
        assert s.signature_valid is True
        assert s.timestamp is not None, "SignerInfo.timestamp non popolato"
        # Stessa finestra del test PAdES: `before`/`after` venivano
        # calcolati e buttati via, quindi il controllo non c'era.
        # Tolleranza di 300 s per drift NTP e ritardo di rete.
        assert s.timestamp.tzinfo is not None
        delta_before = (s.timestamp - before).total_seconds()
        delta_after = (after - s.timestamp).total_seconds()
        assert delta_before >= -300 and delta_after >= -300, (
            f"timestamp fuori finestra: {s.timestamp} (sign window [{before}, {after}])"
        )
        assert s.timestamp_trusted is True, (
            f"TSA non fidata: {s.errors} (tsa_subject={s.tsa_subject!r})"
        )
        assert "freetsa" in s.tsa_subject.lower(), s.tsa_subject
        print(
            f"OK CAdES-T: gen_time={s.timestamp.isoformat()} "
            f"tsa={s.tsa_subject!r} trusted={s.timestamp_trusted}"
        )


if __name__ == "__main__":
    test_pades_level_t_with_freetsa()
    test_cades_level_t_with_freetsa()
    print("\nTest TSA live completati.")


# ---------------------------------------------------------------------------
# Token + timestamp: the combination most qualified-signature users actually
# run, and the one no test covered until a NameError in the slot-sizing code
# surfaced in the interface instead of in CI (see tests/test_signature_slot.py
# for the slot itself). The key is in process here rather than on a card, but
# it reaches Sigillum through the same `hsm` branch a PKCS#11 token does: the
# branch that reserves a slot, which the file path with no TSA never enters.
# ---------------------------------------------------------------------------

class _StubHSM:
    """endesive's BaseHSM contract, backed by an in-process key."""

    def __init__(self, key, cert_der: bytes):
        self._key = key
        self._cert_der = cert_der

    def certificate(self):
        return b"stub", self._cert_der

    def sign(self, keyid, data, hashalgo):
        from cryptography.hazmat.primitives import hashes as _h
        from cryptography.hazmat.primitives.asymmetric import padding as _p
        algo = {"sha256": _h.SHA256(), "sha384": _h.SHA384(),
                "sha512": _h.SHA512()}[hashalgo]
        return self._key.sign(data, _p.PKCS1v15(), algo)


@pytest.mark.parametrize("level", [SignatureLevel.T, SignatureLevel.LT])
def test_an_hsm_credential_signs_with_a_timestamp(level):
    """Both halves of the slot calculation at once: a chain *and* a token."""
    from cryptography.hazmat.primitives import serialization

    from sigillum.core.credentials import SigningCredential

    require_working_tsa(TSA_URL)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cred, chain = _make_credential(tmp)
        hsm_cred = SigningCredential(
            certificate=cred.certificate,
            chain=cred.chain,
            private_key=None,
            hsm=_StubHSM(
                chain.signer_key,
                cred.certificate.public_bytes(serialization.Encoding.DER),
            ),
        )
        pdf = tmp / "doc.pdf"
        pdf.write_bytes(make_minimal_pdf())
        signed = tmp / f"signed-{level.value}.pdf"

        PAdESSigner().sign(pdf, signed, hsm_cred,
                           SignOptions(level=level, tsa_url=TSA_URL))

        info = PAdESVerifier().verify(signed)
        assert len(info.signers) == 1
        s = info.signers[0]
        assert s.hash_valid is True
        assert s.signature_valid is True, f"errori: {s.errors}"
