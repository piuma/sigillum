# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""The space reserved for a PAdES signature, and what happens when it runs out.

Reported as issue #9: signing a PDF with a qualified card and a national TSA
produced no signature. A fixed 8192-byte slot was reserved for the finished
CMS, and the smallest case this suite can build — a two-certificate test chain
plus a FreeTSA token — already filled 7136 of it. A real qualified chain plus
a national QTSA token overruns it, whereupon endesive raises a bare
`AssertionError` whose message is the empty string, so the interface showed
"Signing failed: " and nothing else.

These tests pin both halves of the fix: the slot is now sized from the
credential, and an overflow says what went wrong.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from fixtures import write_fixture_files

from sigillum.core import signer as signer_mod
from sigillum.core.credentials import FileProvider, SigningCredential
from sigillum.core.signer import (
    PAdESSigner,
    SignatureLevel,
    SignOptions,
    _signature_slot_size,
)


class _StubHSM:
    """endesive's BaseHSM contract, backed by an in-process key.

    Lets these tests take the HSM branch — the one a smart card takes, and
    the one that reserves a slot — without a card and without a network.
    """

    def __init__(self, key, cert_der: bytes):
        self._key = key
        self._cert_der = cert_der

    def certificate(self):
        return b"stub", self._cert_der

    def sign(self, keyid, data, hashalgo):
        algo = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(),
                "sha512": hashes.SHA512()}[hashalgo]
        return self._key.sign(data, padding.PKCS1v15(), algo)


def _credential(tmp: Path):
    _pdf, p12, chain = write_fixture_files(tmp, password="test")
    provider = FileProvider(p12)
    return provider, provider.unlock(p12, "test"), chain


def test_the_slot_covers_the_whole_chain_not_a_guess():
    """Every certificate that goes into the CMS is counted in the reservation."""
    with tempfile.TemporaryDirectory() as td:
        provider, cred, _chain = _credential(Path(td))
        try:
            chain_bytes = sum(
                len(c.public_bytes(serialization.Encoding.DER))
                for c in (cred.certificate, *cred.chain)
            )
            slot = _signature_slot_size(cred, with_timestamp=False)
            assert slot >= chain_bytes, (
                "the reservation must at least hold the certificates it embeds"
            )
        finally:
            provider.close()


def test_a_timestamp_reserves_more_than_no_timestamp():
    """The RFC 3161 token embeds the TSA's own chain and dominates the size."""
    with tempfile.TemporaryDirectory() as td:
        provider, cred, _chain = _credential(Path(td))
        try:
            without = _signature_slot_size(cred, with_timestamp=False)
            with_ts = _signature_slot_size(cred, with_timestamp=True)
            assert with_ts > without
            # A FreeTSA token measured 4653 bytes and national QTSA tokens run
            # larger; anything under 8 KB of extra room invites issue #9 back.
            assert with_ts - without >= 8192
        finally:
            provider.close()


def test_the_slot_never_shrinks_below_what_0_3_0_reserved():
    """A credential we cannot measure must not produce a smaller reservation."""
    class _Unmeasurable:
        def public_bytes(self, _encoding):
            raise ValueError("no DER for you")

    cred = SigningCredential(certificate=_Unmeasurable(), chain=[])
    assert _signature_slot_size(cred, with_timestamp=False) >= 8192


def test_a_slot_overflow_explains_itself(monkeypatch):
    """The failure that issue #9 hit must not reach the user as an empty string.

    endesive's assertion carries no message, so `"Signing failed: {ex}"` used
    to render as "Signing failed: ". Squeeze the slot until the CMS cannot fit
    and check that what comes out names the problem and the size.
    """
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        provider, cred, chain = _credential(tmp)
        try:
            # Take the HSM branch, so a slot is reserved with no TSA involved
            # and the test stays offline.
            hsm_cred = SigningCredential(
                certificate=cred.certificate,
                chain=cred.chain,
                private_key=None,
                hsm=_StubHSM(
                    chain.signer_key,
                    cred.certificate.public_bytes(serialization.Encoding.DER),
                ),
            )
            monkeypatch.setattr(signer_mod, "_SLOT_CMS_OVERHEAD", 1)
            monkeypatch.setattr(signer_mod, "_SLOT_TIMESTAMP", 1)
            monkeypatch.setattr(signer_mod, "_SLOT_FLOOR", 512)
            squeezed = _signature_slot_size(hsm_cred, with_timestamp=False)

            with pytest.raises(ValueError) as caught:
                PAdESSigner().sign(
                    tmp / "sample.pdf", tmp / "out.pdf", hsm_cred,
                    SignOptions(level=SignatureLevel.B),
                )
        finally:
            provider.close()

    message = str(caught.value)
    assert message.strip(), "an empty message is the bug, not a report of it"
    assert str(squeezed) in message, (
        "the message must name the size that was too small, so a report can "
        f"say how far over it went (expected {squeezed} in: {message!r})"
    )
    assert isinstance(caught.value.__cause__, AssertionError), (
        "the original assertion stays reachable for debugging"
    )


def test_the_stub_hsm_path_signs_normally_at_the_real_slot_size():
    """Guard against the fix breaking the card path it is meant to serve."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        provider, cred, chain = _credential(tmp)
        try:
            hsm_cred = SigningCredential(
                certificate=cred.certificate,
                chain=cred.chain,
                private_key=None,
                hsm=_StubHSM(
                    chain.signer_key,
                    cred.certificate.public_bytes(serialization.Encoding.DER),
                ),
            )
            out = tmp / "signed.pdf"
            PAdESSigner().sign(
                tmp / "sample.pdf", out, hsm_cred,
                SignOptions(level=SignatureLevel.B),
            )
        finally:
            provider.close()

        data = out.read_bytes()
        assert b"/Type /Sig" in data or b"/Type/Sig" in data
        assert b"/ByteRange" in data


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
