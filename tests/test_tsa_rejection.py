# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""A TSA that refuses must say why, in words.

`request_timestamp_token` has always had a branch that reads the refusal
status and formats the reason. It could never run: asn1crypto's
`tsp.TimeStampResp` declares `timeStampToken` mandatory, where RFC 3161
§2.4.2 makes it OPTIONAL, and a refusing TSA omits it. asn1crypto validates
the whole sequence on the first field access, so reading `["status"]` — the
very field that holds the reason — raised instead, and the user got

    Field "time_stamp_token" is missing from structure
    while parsing asn1crypto.tsp.TimeStampResp

That is how FreeTSA's "Error during serial number generation" reached people
for days, including through five tests of this suite that failed as though
Sigillum had broken.

No network here: the refusals are synthesised.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from asn1crypto import algos, cms, core, tsp

from sigillum.core.timestamp import (
    TimeStampResp,
    TSAConfig,
    _refusal_reason,
    request_timestamp_token,
)


def _rejection(status_string=None, fail_info=None) -> bytes:
    """DER of a TimeStampResp that carries a status and no token."""
    info = {"status": "rejection"}
    if status_string is not None:
        info["status_string"] = status_string
    if fail_info is not None:
        info["fail_info"] = fail_info
    return TimeStampResp({"status": tsp.PKIStatusInfo(info)}).dump()


class _FakeResponse:
    def __init__(self, content: bytes):
        self.content = content
        self.status_code = 200

    def raise_for_status(self):
        return None


def _answer(monkeypatch, der: bytes):
    import requests

    monkeypatch.setattr(requests, "post", lambda *a, **k: _FakeResponse(der))


def test_the_upstream_spec_cannot_parse_a_refusal():
    """Why `TimeStampResp` is defined locally at all."""
    der = _rejection(["nope"])
    with pytest.raises(ValueError, match="time_stamp_token"):
        # Reading the status is what raises: asn1crypto validates the
        # whole sequence on the first field access.
        status = tsp.TimeStampResp.load(der)["status"]
        assert status.native


def test_our_spec_parses_a_refusal():
    parsed = TimeStampResp.load(_rejection(["nope"]))
    assert parsed["status"]["status"].native == "rejection"
    assert not isinstance(parsed["time_stamp_token"], cms.ContentInfo)


def test_refusal_reaches_the_user_with_the_reason(monkeypatch):
    _answer(monkeypatch, _rejection(
        ["Error during serial number generation."],
        {"add_info_not_available"},
    ))
    with pytest.raises(RuntimeError) as caught:
        request_timestamp_token(b"data", TSAConfig(url="https://tsa.example/tsr"))

    message = str(caught.value)
    assert "rejection" in message
    assert "Error during serial number generation." in message, (
        f"the TSA's own words are missing from: {message}"
    )
    assert "add_info_not_available" in message
    assert "time_stamp_token" not in message, (
        "the asn1crypto parse error leaked through instead of the reason"
    )


def test_refusal_without_any_explanation_still_raises_clearly(monkeypatch):
    _answer(monkeypatch, _rejection())
    with pytest.raises(RuntimeError, match="no reason given"):
        request_timestamp_token(b"data", TSAConfig(url="https://tsa.example/tsr"))


def test_refusal_reason_joins_what_the_tsa_said():
    info = tsp.PKIStatusInfo({
        "status": "rejection",
        "status_string": ["first line", "second line"],
        "fail_info": {"bad_alg", "system_failure"},
    })
    reason = _refusal_reason(info)
    assert "first line second line" in reason
    # Sorted so the message does not vary between runs over a set.
    assert "bad_alg, system_failure" in reason


def test_granted_without_a_token_is_not_passed_off_as_success(monkeypatch):
    der = TimeStampResp({"status": tsp.PKIStatusInfo({"status": "granted"})}).dump()
    _answer(monkeypatch, der)
    with pytest.raises(RuntimeError, match="no timestamp token"):
        request_timestamp_token(b"data", TSAConfig(url="https://tsa.example/tsr"))


def test_a_granted_response_still_returns_the_token(monkeypatch):
    """The optional field must not break the path that works."""
    token = cms.ContentInfo({
        "content_type": "data",
        "content": core.OctetString(b"not really a token"),
    })
    der = TimeStampResp({
        "status": tsp.PKIStatusInfo({"status": "granted"}),
        "time_stamp_token": token,
    }).dump()
    _answer(monkeypatch, der)
    assert request_timestamp_token(
        b"data", TSAConfig(url="https://tsa.example/tsr")
    ) == token.dump()


def test_granted_with_mods_is_accepted(monkeypatch):
    """RFC 3161 grants with modifications; refusing it would lose a valid token."""
    token = cms.ContentInfo({
        "content_type": "data",
        "content": core.OctetString(b"token"),
    })
    der = TimeStampResp({
        "status": tsp.PKIStatusInfo({"status": "granted_with_mods"}),
        "time_stamp_token": token,
    }).dump()
    _answer(monkeypatch, der)
    assert request_timestamp_token(b"data", TSAConfig(url="https://tsa.example/tsr"))


def test_basic_auth_is_sent_when_credentials_are_configured(monkeypatch):
    """The qualified Italian TSAs answer 401 without this."""
    captured = {}
    token = cms.ContentInfo({
        "content_type": "data", "content": core.OctetString(b"t"),
    })
    der = TimeStampResp({
        "status": tsp.PKIStatusInfo({"status": "granted"}),
        "time_stamp_token": token,
    }).dump()

    import requests

    def capture(url, data=None, headers=None, timeout=None):
        captured.update(url=url, headers=headers or {})
        return _FakeResponse(der)

    monkeypatch.setattr(requests, "post", capture)
    request_timestamp_token(
        b"data",
        TSAConfig(url="https://tsa.example/tsr", username="u", password="p"),
    )

    from base64 import b64encode

    expected = b64encode(b"u:p").decode()
    assert captured["headers"].get("Authorization") == f"Basic {expected}"
    assert captured["headers"].get("Content-Type") == "application/timestamp-query"


def test_the_digest_algorithm_reaches_the_request(monkeypatch):
    captured = {}
    token = cms.ContentInfo({
        "content_type": "data", "content": core.OctetString(b"t"),
    })
    der = TimeStampResp({
        "status": tsp.PKIStatusInfo({"status": "granted"}),
        "time_stamp_token": token,
    }).dump()

    import requests

    def capture(url, data=None, headers=None, timeout=None):
        captured["body"] = data
        return _FakeResponse(der)

    monkeypatch.setattr(requests, "post", capture)
    request_timestamp_token(
        b"data", TSAConfig(url="https://tsa.example/tsr"), hash_algorithm="sha512",
    )

    request = tsp.TimeStampReq.load(captured["body"])
    algorithm = request["message_imprint"]["hash_algorithm"]["algorithm"].native
    assert algorithm == "sha512"
    assert isinstance(
        request["message_imprint"]["hash_algorithm"], algos.DigestAlgorithm,
    )
