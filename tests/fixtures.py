# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Helpers per i test: PDF minimale e una chain CA -> Signer in PKCS#12."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sigillum.core.selfsign import GeneratedChain, chain_to_pkcs12, generate_chain


def make_minimal_pdf() -> bytes:
    """Return a syntactically valid 1-page empty PDF with correct xref offsets."""
    header = b"%PDF-1.4\n"
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
    ]
    body = bytearray(header)
    offsets = []
    for obj in objs:
        offsets.append(len(body))
        body.extend(obj)

    xref_offset = len(body)
    xref = bytearray(b"xref\n0 4\n0000000000 65535 f \n")
    for off in offsets:
        xref.extend(f"{off:010d} 00000 n \n".encode())

    trailer = (
        b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n"
        + str(xref_offset).encode()
        + b"\n%%EOF\n"
    )
    return bytes(body) + bytes(xref) + trailer


# The chain builder lives in the core now (`sigillum.core.selfsign`), because
# the GUI offers it too: without a card or a real .p12 the signing half of the
# application cannot be reached at all. These names keep the historic subject
# strings that several tests assert on, rather than the loud "NOT QUALIFIED"
# defaults the interface uses.
TestChain = GeneratedChain


def make_test_chain() -> GeneratedChain:
    """Build a 2-level chain: self-signed CA -> leaf signing cert."""
    return generate_chain(
        common_name="Sigillum Test Signer",
        ca_common_name="Sigillum Test CA",
        organization="Sigillum Test",
    )


def make_p12_from_chain(chain: GeneratedChain, password: str = "test") -> bytes:
    """Serialize the leaf + CA chain into a PKCS#12 blob."""
    return chain_to_pkcs12(chain, password)


def write_fixture_files(
    tmpdir: Path, password: str = "test"
) -> tuple[Path, Path, TestChain]:
    """Write a minimal PDF and a PKCS#12 (chain CA->signer) into tmpdir."""
    pdf_path = tmpdir / "sample.pdf"
    p12_path = tmpdir / "test.p12"
    chain = make_test_chain()
    pdf_path.write_bytes(make_minimal_pdf())
    p12_path.write_bytes(make_p12_from_chain(chain, password))
    return pdf_path, p12_path, chain


def require_working_tsa(url: str, timeout: float = 5.0) -> None:
    """Skip the calling test unless the TSA is up *and* issuing timestamps.

    A TCP probe alone is not enough. FreeTSA — the TSA every live test here
    uses — has been answering every request with "Error during serial number
    generation" for days: the port is open, the service is not. Without this
    check the tests fail on a third party's outage as though Sigillum had
    regressed, which is how five of them went red during unrelated work.

    It also replaces a `print` and a `return`, which pytest records as a
    *pass*: a suite reporting green for tests that never ran.
    """
    import socket
    from urllib.parse import urlparse

    import pytest

    host = urlparse(url).hostname
    port = 443 if url.startswith("https") else 80
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        pytest.skip(f"TSA {url} non raggiungibile: {exc}")

    from sigillum.core.timestamp import TSAConfig, request_timestamp_token

    try:
        request_timestamp_token(b"probe", TSAConfig(url=url), timeout=timeout)
    except RuntimeError as exc:  # the TSA answered, and refused
        pytest.skip(f"TSA {url} non sta rilasciando marche temporali: {exc}")
    except Exception as exc:  # noqa: BLE001 — network, TLS, proxy: not our bug
        pytest.skip(f"TSA {url} non utilizzabile: {exc}")
