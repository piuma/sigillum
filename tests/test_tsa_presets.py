# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Are the TSA endpoints we ship still there?

Issue #5: the InfoCert preset pointed at `stamper.infocert.it`, which stopped
resolving after the Tinexta merger. Nothing in the project noticed — the URL
sat in a list in the GUI and was only ever exercised by a user with a
contract, who then reported it as "it doesn't work". Presets are data about
other people's infrastructure and they rot silently; this is what watches
them.

The distinction that makes the test useful rather than noisy:

  * a host that does not resolve, or a 404 — the URL is **wrong**, and that
    is a failure. Providers move endpoints and nobody tells us.
  * a refused connection, a timeout, a 5xx — the provider is having a bad
    day, which says nothing about our URL, so the test skips.

Marked `network`, so it is excluded from the package builds (`-m "not
network and not hardware"`) and from anyone's offline run.
"""
from __future__ import annotations

import hashlib
import socket
import sys
from pathlib import Path
from urllib.parse import urlparse

import pytest
from asn1crypto import algos, tsp

pytestmark = pytest.mark.network

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sigillum.core.timestamp import TSA_PRESETS

PRESET_IDS = [urlparse(url).hostname for _label, url in TSA_PRESETS]


def _probe_request() -> bytes:
    """An RFC 3161 request, hand-rolled so this tests the endpoint and not us."""
    return tsp.TimeStampReq({
        "version": "v1",
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "hashed_message": hashlib.sha256(b"sigillum preset probe").digest(),
        }),
        "cert_req": True,
    }).dump()


@pytest.mark.parametrize("label,url", TSA_PRESETS, ids=PRESET_IDS)
def test_preset_host_resolves(label, url):
    """A preset whose host has no DNS record is simply wrong."""
    host = urlparse(url).hostname
    try:
        socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        pytest.fail(
            f"{label}: {host} does not resolve ({exc}). The provider has "
            f"moved or renamed the endpoint — update TSA_PRESETS in "
            f"src/sigillum/core/timestamp.py."
        )


@pytest.mark.parametrize("label,url", TSA_PRESETS, ids=PRESET_IDS)
def test_preset_endpoint_answers_as_a_tsa(label, url):
    """The URL still speaks RFC 3161, or still asks who is calling.

    401/403 is the expected answer from the Italian qualified TSAs, which
    need a contract: it proves the endpoint is live and that the credential
    fields in the UI are the right ones to fill in. 404 proves the opposite.
    """
    import requests

    try:
        response = requests.post(
            url,
            data=_probe_request(),
            headers={"Content-Type": "application/timestamp-query"},
            timeout=15,
        )
    except requests.exceptions.RequestException as exc:
        pytest.skip(f"{label}: not reachable right now ({exc})")

    if response.status_code in (401, 403):
        return  # live, and asking for the contract credentials
    if response.status_code >= 500:
        pytest.skip(f"{label}: provider-side error {response.status_code}")
    assert response.status_code == 200, (
        f"{label}: {url} answered {response.status_code} — the endpoint is "
        f"gone or has moved; update TSA_PRESETS in "
        f"src/sigillum/core/timestamp.py"
    )
    content_type = response.headers.get("Content-Type", "")
    assert "timestamp-reply" in content_type, (
        f"{label}: answered 200 but with {content_type!r}, which is not an "
        f"RFC 3161 reply — the URL probably points at a web page now"
    )
