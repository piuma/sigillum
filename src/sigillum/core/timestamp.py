# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Standalone time-stamping for files (RFC 3161 + ETSI TS 119 422).

Two output formats:

  - **TSR** (`.tsr`) — just the DER-encoded TimeStampToken returned by the
    TSA. Contains the hash of the original file and the TSA's signature
    over it, but NOT the file itself. To verify, the original file must
    be supplied alongside.

  - **TSD** (`.tsd`) — an ETSI TS 119 422 *TimeStampedData* envelope: a
    CMS-wrapped structure that holds both the original file's bytes and
    the TimeStampToken. Self-contained: verification needs only the .tsd.

This module talks to the TSA directly (it doesn't go through endesive's
signing path, which is signer-side). The HTTP request is the standard
RFC 3161 `application/timestamp-query` POST, optionally with HTTP Basic
Auth credentials for qualified Italian TSAs.
"""
from __future__ import annotations

import hashlib
import os
import time
from base64 import b64encode
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

import requests
from asn1crypto import algos, cms, core, tsp
from cryptography import x509

from ..i18n import _
from .verifier import SignerInfo, VerifyResult, _verify_timestamp

# id-ct-timestampedData = 1.2.840.113549.1.9.16.1.31 (ETSI TS 119 422 / RFC 5544).
# asn1crypto's tsp module already defines TimeStampedData, MetaData, Evidence,
# TimeStampTokenEvidence, and TimeStampAndCRL, and registers the OID against
# ContentInfo._oid_specs — we reuse them verbatim for full interop.
_TIMESTAMPED_DATA_NAME = "timestamped_data"


#: Ready-made TSA endpoints offered in the GUI, as (label, url). They live
#: here rather than next to the widget that shows them: they are data about
#: external services, they rot when a provider moves — issue #5, where
#: InfoCert's old host stopped resolving after the Tinexta merger — and
#: tests/test_tsa_presets.py watches them, which it cannot do from a module
#: that needs GTK to import.
#:
#: The Italian qualified TSAs need a contract; they answer 401 and the
#: username/password are HTTP Basic credentials.
TSA_PRESETS: list[tuple[str, str]] = [
    (_("FreeTSA — free, non-qualified"),
     "https://freetsa.org/tsr"),
    (_("Aruba PEC — IT qualified (contract required)"),
     "https://servizi.arubapec.it/tsa/ngrequest.php"),
    # Was https://stamper.infocert.it/tsa/ngrequest.php until the Tinexta
    # merger: that host no longer resolves at all (GitHub issue #5). The
    # live endpoint answers 401 with
    #   WWW-Authenticate: Basic realm="InfoCert DTS Authentication Area"
    (_("Tinexta InfoCert — IT qualified (contract required)"),
     "https://digitaltimestamp.infocert.it/idts-rest/dts/timestamp"),
    (_("Namirial — IT qualified (contract required)"),
     "https://timestamp.namirialtsp.com"),
    (_("DigiCert — free, non-qualified"),
     "http://timestamp.digicert.com"),
]


class TimeStampResp(core.Sequence):
    """RFC 3161 TimeStampResp, with timeStampToken genuinely optional.

    asn1crypto's `tsp.TimeStampResp` declares the token mandatory, but
    RFC 3161 §2.4.2 makes it OPTIONAL and a TSA that refuses omits it:

        TimeStampResp ::= SEQUENCE {
            status          PKIStatusInfo,
            timeStampToken  TimeStampToken  OPTIONAL }

    asn1crypto parses lazily and validates the whole sequence on the first
    field access, so with its own spec even reading `["status"]` raises
    ValueError on a refusal — which is exactly when the status is the thing
    worth reading. The refusal reached the user as

        Field "time_stamp_token" is missing from structure
        while parsing asn1crypto.tsp.TimeStampResp

    instead of whatever the TSA said was wrong, and the code below that
    formats the real reason could never run.
    """

    # ClassVar only to satisfy the linter: asn1crypto reads `_fields` off
    # the class and the list is its API, not mutable state of ours.
    _fields: ClassVar[list] = [
        ("status", tsp.PKIStatusInfo),
        ("time_stamp_token", cms.ContentInfo, {"optional": True}),
    ]


def _refusal_reason(status_info: tsp.PKIStatusInfo) -> str:
    """Everything the TSA said about why it refused, in one line."""
    parts: list[str] = []
    text = status_info["status_string"].native if "status_string" in status_info else None
    if text:
        # PKIFreeText is a sequence of strings, so .native is a list.
        parts.append(" ".join(text) if isinstance(text, (list, tuple)) else str(text))
    failure = status_info["fail_info"].native if "fail_info" in status_info else None
    if failure:
        parts.append(
            ", ".join(sorted(failure)) if isinstance(failure, set) else str(failure)
        )
    return " — ".join(parts)


# ----- HTTP round-trip with the TSA -----

@dataclass
class TSAConfig:
    url: str
    username: str | None = None
    password: str | None = None


def request_timestamp_token(
    file_bytes: bytes,
    tsa: TSAConfig,
    *,
    hash_algorithm: str = "sha256",
    timeout: float = 30.0,
) -> bytes:
    """Make an RFC 3161 request and return the DER-encoded TimeStampToken.

    The returned bytes are exactly the content of a `.tsr` file.
    """
    digest = hashlib.new(hash_algorithm, file_bytes).digest()
    req = tsp.TimeStampReq({
        "version": 1,
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": hash_algorithm}),
            "hashed_message": digest,
        }),
        # Nonce is a 64-bit random-ish int to prevent replay across requests.
        "nonce": int(time.time() * 1_000_000) ^ int.from_bytes(os.urandom(4), "big"),
        "cert_req": True,
    })
    headers = {"Content-Type": "application/timestamp-query"}
    if tsa.username and tsa.password:
        auth = b64encode(f"{tsa.username}:{tsa.password}".encode()).decode("ascii")
        headers["Authorization"] = f"Basic {auth}"

    resp = requests.post(tsa.url, data=req.dump(), headers=headers, timeout=timeout)
    resp.raise_for_status()

    tsp_resp = TimeStampResp.load(resp.content)
    status = tsp_resp["status"]["status"].native
    if status not in ("granted", "granted_with_mods"):
        raise RuntimeError(_("TSA rejected the request: status={status!r} ({reason})").format(
            status=status, reason=_refusal_reason(tsp_resp["status"]) or _("no reason given"),
        ))
    token = tsp_resp["time_stamp_token"]
    if not isinstance(token, cms.ContentInfo):
        # Granted but nothing attached: malformed, and worth saying so
        # rather than failing later on an empty token. RuntimeError and not
        # TypeError (which the linter suggests): the server sent a bad
        # answer, nobody passed us an argument of the wrong type.
        raise RuntimeError(
            _("TSA answered {status!r} but attached no timestamp token").format(status=status)
        )
    return token.dump()


# ----- TSR / TSD producers -----

def make_tsr(input_path: Path, output_path: Path, tsa: TSAConfig) -> Path:
    """Timestamp a file and save just the DER TimeStampToken (.tsr)."""
    token_der = request_timestamp_token(input_path.read_bytes(), tsa)
    output_path.write_bytes(token_der)
    return output_path


def make_tsd(input_path: Path, output_path: Path, tsa: TSAConfig) -> Path:
    """Timestamp a file and save an ETSI TS 119 422 TimeStampedData envelope.

    The envelope embeds both the original content and the TimeStampToken,
    so verification doesn't need access to the original file separately.
    """
    file_bytes = input_path.read_bytes()
    token_der = request_timestamp_token(file_bytes, tsa)

    # `time_stamp` in TimeStampAndCRL is modelled as EncapsulatedContentInfo
    # by asn1crypto. The raw TST bytes (which are RFC 3161 ContentInfo) parse
    # cleanly into ECI and round-trip identically, so this is the simplest
    # way to embed the TST without re-encoding it.
    tst_eci = cms.EncapsulatedContentInfo.load(token_der)
    tsd = tsp.TimeStampedData({
        "version": "v1",
        "meta_data": tsp.MetaData({
            # hash_protected=False means metadata are not part of the imprint
            # (the TST only signs the raw content). Matches Aruba/InfoCert.
            "hash_protected": False,
            "file_name": input_path.name,
        }),
        "content": core.OctetString(file_bytes),
        "temporal_evidence": tsp.Evidence(
            name="tst_evidence",
            value=tsp.TimeStampTokenEvidence([
                tsp.TimeStampAndCRL({"time_stamp": tst_eci}),
            ]),
        ),
    })
    ci = cms.ContentInfo({
        "content_type": _TIMESTAMPED_DATA_NAME,
        "content": tsd,
    })
    output_path.write_bytes(ci.dump())
    return output_path


# ----- Verification -----

def _verify_token_against_bytes(
    token_der: bytes,
    original_bytes: bytes,
    tsa_trusted_certs: Sequence[x509.Certificate],
) -> SignerInfo:
    """Common verification path used by both TSR and TSD.

    Re-uses the helpers in `verifier.py` so the result objects look the same
    as for embedded timestamps in PAdES/CAdES/XAdES signatures.
    """
    info = SignerInfo()

    # Re-use `_verify_timestamp` which validates message_imprint, the CMS
    # signature, and the TSA cert chain. It expects the SignedData inside
    # the TimeStampToken (a ContentInfo); for a standalone timestamp the
    # "signer signature" passed in is the original file's bytes.
    tst_ci = cms.ContentInfo.load(token_der)
    signed_data = tst_ci["content"]
    _verify_timestamp(signed_data, original_bytes, list(tsa_trusted_certs), info)

    # The helper reports hash mismatch via info.errors; promote to flags so
    # SignerInfo.valid reflects the actual state.
    info.hash_valid = info.timestamp is not None and not any(
        "message_imprint" in e or "imprint" in e for e in info.errors
    )
    info.signature_valid = info.timestamp is not None and not any(
        "firma del TSA" in e or "verifica firma TSA" in e for e in info.errors
    )
    info.cert_trusted = info.timestamp_trusted
    return info


def verify_tsr(
    tsr_path: Path,
    original_path: Path,
    *,
    tsa_trusted_certs: Sequence[x509.Certificate] = (),
) -> VerifyResult:
    """Verify a .tsr against the (separately provided) original file."""
    token_der = tsr_path.read_bytes()
    info = _verify_token_against_bytes(
        token_der, original_path.read_bytes(), tsa_trusted_certs,
    )
    return VerifyResult(signers=[info])


def verify_tsd(
    tsd_path: Path,
    *,
    tsa_trusted_certs: Sequence[x509.Certificate] = (),
) -> VerifyResult:
    """Verify a .tsd envelope: extract embedded content + token + check."""
    ci = cms.ContentInfo.load(tsd_path.read_bytes())
    if ci["content_type"].native != _TIMESTAMPED_DATA_NAME:
        return VerifyResult(errors=[_("not a TSD file (wrong content_type)")])
    tsd = ci["content"]
    content_field = tsd["content"]
    if content_field is None or isinstance(content_field, core.Void):
        return VerifyResult(errors=[_("TSD with no embedded content")])
    content_bytes = content_field.native
    evidence = tsd["temporal_evidence"]
    if evidence.name != "tst_evidence":
        return VerifyResult(errors=[_("unsupported evidence: {name}").format(name=evidence.name)])
    tst_seq = evidence.chosen
    if len(tst_seq) == 0:
        return VerifyResult(errors=[_("TSD with no TimeStampToken")])
    token_der = tst_seq[0]["time_stamp"].dump()
    info = _verify_token_against_bytes(token_der, content_bytes, tsa_trusted_certs)
    return VerifyResult(signers=[info])


def extract_tsd_content(tsd_path: Path) -> tuple[str | None, bytes]:
    """Read filename + content from a .tsd envelope (no verification)."""
    ci = cms.ContentInfo.load(tsd_path.read_bytes())
    if ci["content_type"].native != _TIMESTAMPED_DATA_NAME:
        raise ValueError(_("not a TSD file"))
    tsd = ci["content"]
    content_field = tsd["content"]
    if content_field is None or isinstance(content_field, core.Void):
        raise ValueError(_("TSD with no embedded content"))
    meta = tsd["meta_data"]
    fname = None
    if meta is not None and not isinstance(meta, core.Void):
        fn = meta["file_name"]
        if fn is not None and not isinstance(fn, core.Void):
            fname = fn.native
    return fname, content_field.native
