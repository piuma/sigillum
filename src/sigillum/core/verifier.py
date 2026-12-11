# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Verifier abstractions for signed artifacts."""
from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import os
import warnings
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from ..i18n import _

# Imported at module level, not lazily: importing `lt` is what registers the
# certValues / revocationValues attribute OIDs with asn1crypto, and that must
# happen before any CMS is parsed (see the note in lt.py).
from .lt import REVOCATION_VALUES_OID
from .pdf_coverage import Coverage
from .revocation import RevocationInfo, RevocationStatus

try:
    from cryptography.utils import CryptographyDeprecationWarning
except ImportError:  # pragma: no cover — defensive, very old cryptography
    CryptographyDeprecationWarning = DeprecationWarning  # type: ignore[assignment]


@contextlib.contextmanager
def _silenced():
    """Silence noisy chatter that endesive emits during verification.

    endesive uses bare `print()` for diagnostic messages (the `**********`
    banners on cert validation failures), and loading certifi's CA bundle
    triggers CryptographyDeprecationWarning for certs with non-positive
    serials. Neither indicates a problem in our code, but both clutter the
    UI. This context manager redirects stdout to /dev/null and filters the
    crypto warning during the wrapped block.
    """
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
        with open(os.devnull, "w") as devnull, contextlib.redirect_stdout(devnull):
            yield


def _verify_cert_chain(
    leaf: x509.Certificate,
    intermediates: list[x509.Certificate],
    trusted_roots: list[x509.Certificate],
) -> bool:
    """Walk a cert path from `leaf` to a trusted root, verifying each step.

    We use `Certificate.verify_directly_issued_by` so signatures are checked
    cryptographically (not just name-matched). cryptography's `PolicyBuilder`
    verifiers are TLS-specific (require SAN / hostname / EKU) — unsuitable for
    document-signing or TSA certs, which is why we walk manually.
    """
    if not trusted_roots:
        return False
    trusted_fps = {c.fingerprint(hashes.SHA256()) for c in trusted_roots}
    candidates = list(intermediates) + list(trusted_roots)

    current = leaf
    seen: set[bytes] = set()
    while True:
        if current.fingerprint(hashes.SHA256()) in trusted_fps:
            return True
        if current.fingerprint(hashes.SHA256()) in seen:
            return False  # cycle
        seen.add(current.fingerprint(hashes.SHA256()))

        issuer = None
        for candidate in candidates:
            try:
                current.verify_directly_issued_by(candidate)
            except Exception:  # noqa: BLE001 — try next candidate on any failure
                continue
            issuer = candidate
            break
        if issuer is None:
            return False
        current = issuer


def _verify_timestamp(
    tspdata,
    signer_signature_bytes: bytes,
    tsa_trusted_certs: list[x509.Certificate],
    info: SignerInfo,
) -> None:
    """Populate timestamp-related fields on `info` from a TSA token.

    Sets `timestamp`, `tsa_subject`, and `timestamp_trusted`. The token is
    considered trusted only when:
      1. TSTInfo is parseable and `gen_time` is present
      2. The TSA's CMS signature on TSTInfo verifies cryptographically
      3. `message_imprint` equals SHA-256 of the signer's signature bytes
      4. The TSA cert chains up to a configured TSA trust root
    """
    if tspdata is None:
        return

    try:
        if tspdata["encap_content_info"]["content_type"].native != "tst_info":
            return
        tst = tspdata["encap_content_info"]["content"].parsed
        info.timestamp = tst["gen_time"].native
    except Exception as ex:  # noqa: BLE001
        info.errors.append(_("TSTInfo parsing failed: {ex}").format(ex=ex))
        return

    # Find TSA's signing cert + intermediates in the timestamp's SignedData.
    from cryptography.x509 import load_der_x509_certificate

    try:
        signer_info_t = tspdata["signer_infos"][0]
        sid_serial = signer_info_t["sid"].native["serial_number"]
    except Exception as ex:  # noqa: BLE001
        info.errors.append(_("TSA signer_info not readable: {ex}").format(ex=ex))
        return

    tsa_cert = None
    tsa_chain: list[x509.Certificate] = []
    for asn1cert in tspdata["certificates"]:
        der = asn1cert.chosen.dump()
        cert = load_der_x509_certificate(der)
        if asn1cert.native["tbs_certificate"]["serial_number"] == sid_serial:
            tsa_cert = cert
        else:
            tsa_chain.append(cert)
    if tsa_cert is None:
        info.errors.append(_("TSA certificate is not present in the token"))
        return
    info.tsa_subject = tsa_cert.subject.rfc4514_string()

    # Re-use endesive's CMS verifier on the timestamp's SignedData. It expects
    # `datau` to be the encapsulated content for detached cases; for TST tokens
    # the SignedData is structured exactly like ours, so we can call decompose
    # via PDFVerifier (the helper is stateless w.r.t. PDF specifics here).
    try:
        from endesive.pdf.verify import PDFVerifier
        with _silenced():
            pv = PDFVerifier(b"%PDF-1.4\n%%EOF\n")  # stub; only decompose is used
            # Names, not `_`: a throwaway `_` here would shadow the i18n
            # function for the rest of this function, and the first error
            # message we tried to build would crash instead.
            (_tsd, _tsp, _tsigned, _tcert, _tothercerts, _hashok, tsa_sig_ok) = (
                pv.decompose_signed_data(b"", tspdata)
            )
    except Exception as ex:  # noqa: BLE001
        info.errors.append(_("TSA signature verification failed: {ex}").format(ex=ex))
        return

    if not tsa_sig_ok:
        info.errors.append(_("TSA signature on TSTInfo is not valid"))
        return

    # Check message_imprint covers the user signature.
    try:
        algo = tst["message_imprint"]["hash_algorithm"]["algorithm"].native
        expected = hashlib.new(algo, signer_signature_bytes).digest()
        actual = tst["message_imprint"]["hashed_message"].native
    except Exception as ex:  # noqa: BLE001
        info.errors.append(_("message_imprint not readable: {ex}").format(ex=ex))
        return
    if expected != actual:
        info.errors.append(
            _("timestamp message_imprint does not match the signature")
        )
        return

    # Chain the TSA cert up to a configured TSA root.
    if _verify_cert_chain(tsa_cert, tsa_chain, tsa_trusted_certs):
        info.timestamp_trusted = True
    else:
        info.errors.append(_("TSA certificate cannot be chained to a trusted root"))


@dataclass
class SignerInfo:
    """Result for a single signature inside a document.

    Three independent flags map directly to the booleans returned by
    `endesive.verifier.verify`:
      - `hash_valid`:      message-digest covers the signed bytes
      - `signature_valid`: cryptographic signature checks out with the cert
      - `cert_trusted`:    cert chain validates against the trust store

    For -T signatures (with TSA), three more describe the timestamp:
      - `timestamp`:         the TSA `gen_time` (None if no TSA present)
      - `tsa_subject`:       the TSA's signing cert subject (RFC 4514)
      - `timestamp_trusted`: full TSA verification — signature on TSTInfo OK,
                             message_imprint covers the signer's signature,
                             and the TSA cert chains up to a trusted TSA root.

    `revocation` carries the outcome of the revocation check (embedded OCSP /
    CRL material, or a live lookup when the caller asked for one). It stays
    `NOT_CHECKED` for B/T signatures that carry no validation material.

    `valid` is True only when the signature chain is fully trusted *and* the
    certificate was not revoked at signing time. A timestamp is *informational
    unless* `timestamp_trusted` is True.
    """
    subject: str = ""
    issuer: str = ""
    serial: str = ""
    #: Validity window of the signing certificate. Not used by `valid` —
    #: `_verify_cert_chain` deliberately checks issuance, not dates, because
    #: a certificate that has since expired signed perfectly good documents
    #: while it was alive. It is recorded so that `core.etsi` can tell
    #: EXPIRED (proven, with a trusted timestamp) from OUT_OF_BOUNDS_NO_POE
    #: (expired now, nobody can say when it signed), which is a distinction
    #: ETSI EN 319 102-1 makes and a boolean cannot.
    not_before: datetime | None = None
    not_after: datetime | None = None
    signing_time: datetime | None = None
    timestamp: datetime | None = None
    tsa_subject: str = ""
    hash_valid: bool = False
    signature_valid: bool = False
    cert_trusted: bool = False
    timestamp_trusted: bool = False
    revocation: RevocationInfo = field(default_factory=RevocationInfo)
    errors: list[str] = field(default_factory=list)

    @property
    def revoked(self) -> bool:
        """True when the revocation invalidates *this* signature.

        Revocation is not retroactive: a signature made while the certificate
        was still good stays good, which is the whole reason a -T signature
        carries a trusted timestamp (ETSI EN 319 102-1 §5.2.5.4 — the
        revocation time is compared against the best-signature-time). Two
        exceptions, and they matter:

          - a compromise (`keyCompromise` / `caCompromise`) says the key was in
            someone else's hands, so an earlier timestamp proves only that the
            forgery is old;
          - without a *trusted* timestamp there is no time to compare against,
            so the revocation stands.
        """
        if self.revocation.status is not RevocationStatus.REVOKED:
            return False
        if self.revocation.compromise:
            return True
        revoked_at = self.revocation.revoked_at
        if not (self.timestamp_trusted and self.timestamp and revoked_at):
            return True
        return _as_utc(self.timestamp) >= _as_utc(revoked_at)

    @property
    def valid(self) -> bool:
        return (
            self.hash_valid
            and self.signature_valid
            and self.cert_trusted
            and not self.revoked
        )


def _as_utc(value: datetime) -> datetime:
    """Compare timestamps from different libraries without tripping over tzinfo.

    asn1crypto hands back timezone-aware `gen_time`, cryptography's older
    revocation accessors hand back naive UTC.
    """
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def _record_signer_cert(info: SignerInfo, cert: x509.Certificate) -> None:
    """Copy the identifying fields of the signing certificate onto *info*.

    One function for all three formats: PAdES, CAdES and XAdES each find the
    leaf differently, but what gets recorded from it must not drift apart —
    a field populated for two formats out of three is a bug that only shows
    up in whichever one nobody tested.
    """
    info.subject = cert.subject.rfc4514_string()
    info.issuer = cert.issuer.rfc4514_string()
    info.serial = format(cert.serial_number, "x")
    # `not_valid_before_utc` needs cryptography >= 42, which pyproject pins.
    info.not_before = cert.not_valid_before_utc
    info.not_after = cert.not_valid_after_utc


@dataclass
class VerifyResult:
    """Outcome of verifying a signed document.

    A document can have multiple signatures (controfirme / firme parallele):
    `signers` contains one entry per signature found.

    `coverage` is PDF-only: it says whether the signatures actually protect
    every byte of the file (see `pdf_coverage`). A document whose tail was
    modified after signing is never `all_valid`, however impeccable the
    signature over the part it does cover.
    """
    signers: list[SignerInfo] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    coverage: Coverage | None = None

    @property
    def all_valid(self) -> bool:
        if self.coverage is not None and self.coverage.modified:
            return False
        return bool(self.signers) and all(s.valid for s in self.signers)


# Cap how many CMS layers `extract_p7m_content` is willing to peel through
# in recursive mode. Mirrors CAdESVerifier._MAX_NESTED_DEPTH and protects
# against pathological / hostile input.
_MAX_EXTRACT_DEPTH = 5


def extract_p7m_content(p7m_path: Path, recursive: bool = True) -> bytes:
    """Return the payload embedded inside a CMS SignedData (.p7m).

    The typical Italian QES `.p7m` is *enveloping*: it carries the original
    file's bytes inside ``signed_data.encap_content_info.content``. This
    helper returns those bytes verbatim so the caller can write them back
    to disk (e.g. a `.p7m` extracted into the original `.pdf`).

    When *recursive* is True (default), if the extracted payload is itself
    another CMS SignedData (countersignature / re-enveloping workflow,
    common when a `.p7m` is signed again) keep peeling layers until the
    payload is no longer CMS, up to ``_MAX_EXTRACT_DEPTH`` levels — so the
    caller gets the *original* document regardless of how many times it
    was re-signed. Pass ``recursive=False`` to extract a single layer.

    Raises ``ValueError`` if the file is not a CMS SignedData or if the
    signature is *detached* (no embedded content — the original file would
    have to be provided externally and there is nothing to extract).
    """
    from asn1crypto import cms as asn1cms

    data = p7m_path.read_bytes()
    try:
        ci = asn1cms.ContentInfo.load(data)
    except Exception as ex:
        raise ValueError(_("not a CMS file: {ex}").format(ex=ex)) from ex
    if ci["content_type"].native != "signed_data":
        raise ValueError(_("not a CMS SignedData ({kind})").format(
            kind=ci["content_type"].native))

    for _depth in range(_MAX_EXTRACT_DEPTH):
        encap = ci["content"]["encap_content_info"]
        embedded = encap["content"]
        if embedded is None or not embedded.contents:
            raise ValueError(_(
                "detached signature: no embedded content to extract"
            ))
        payload = embedded.native if isinstance(embedded.native, bytes) else bytes(embedded)
        if not recursive:
            return payload
        # Stop as soon as the payload is no longer a CMS SignedData.
        try:
            inner = asn1cms.ContentInfo.load(payload)
        except Exception:  # noqa: BLE001 — payload is the real document
            return payload
        if inner["content_type"].native != "signed_data":
            return payload
        ci = inner
    return payload


class Verifier(ABC):
    """Verify a signed artifact.

    `trusted_certs` extends the trust store used to validate the SIGNER's
    cert (certifi roots + these). `tsa_trusted_certs` is a separate trust
    store used only for validating the timestamp's TSA cert chain — typical
    deployment keeps the two completely separate (signer roots come from
    AgID/EUTL, TSA roots are explicitly enrolled by the user).

    `check_revocation` enables a *live* revocation lookup (OCSP over AIA, then
    CRL over CRL-DP) for signatures that carry no embedded validation material.
    It is off by default because it phones home; material embedded in the
    signature is always read, since that costs nothing and is the point of an
    LT signature.
    """

    def __init__(
        self,
        trusted_certs: Sequence[x509.Certificate] | None = None,
        tsa_trusted_certs: Sequence[x509.Certificate] | None = None,
        check_revocation: bool = False,
    ):
        self.trusted_certs = list(trusted_certs or [])
        self.tsa_trusted_certs = list(tsa_trusted_certs or [])
        self.check_revocation = check_revocation

    @abstractmethod
    def verify(self, path: Path, original_path: Path | None = None) -> VerifyResult:
        """Verify a signed artifact.

        `original_path` is only consulted for detached signatures (typically
        CAdES detached); for PAdES it is ignored.
        """

    def _apply_revocation(
        self,
        info: SignerInfo,
        leaf: x509.Certificate | None,
        candidates: Sequence[x509.Certificate],
        *,
        ocsp_blobs: Sequence[bytes] = (),
        crl_blobs: Sequence[bytes] = (),
    ) -> None:
        """Fill `info.revocation`, staying silent when there is nothing to say.

        With no embedded material and no live check requested the status stays
        `NOT_CHECKED`: a B-level signature should not be decorated with an
        "unavailable" verdict nobody asked for.
        """
        if leaf is None:
            return
        if not (ocsp_blobs or crl_blobs or self.check_revocation):
            return

        from . import revocation as rev

        pool = list(candidates) + list(self.trusted_certs)
        issuer = rev.find_issuer(leaf, pool) or rev.issuer_from_ocsp_material(
            leaf, ocsp_blobs)
        info.revocation = rev.check_certificate(
            leaf, issuer,
            ocsp_blobs=ocsp_blobs, crl_blobs=crl_blobs,
            live=self.check_revocation,
        )
        if info.revocation.status is RevocationStatus.REVOKED:
            info.errors.append(_("signer certificate: {state}").format(
                state=info.revocation.describe()))


def revocation_values_from_signer(signer_info) -> tuple[list[bytes], list[bytes]]:
    """Pull `id-aa-ets-revocationValues` out of a CMS SignerInfo.

    Returns `(ocsp_blobs, crl_blobs)` as DER. The OCSP entries are bare
    `BasicOCSPResponse` structures (RFC 5126 §6.3.4), which is why
    `revocation.load_ocsp_response` accepts that shape.
    """
    from asn1crypto import core

    ocsp_blobs: list[bytes] = []
    crl_blobs: list[bytes] = []
    unsigned = signer_info["unsigned_attrs"]
    if unsigned is None or isinstance(unsigned, core.Void):
        return ocsp_blobs, crl_blobs
    for attr in unsigned:
        # The dotted form is accepted too: it is what a type reports when its
        # `.native` was cached before the OID map was populated.
        if attr["type"].native not in ("revocation_values", REVOCATION_VALUES_OID):
            continue
        for values in attr["values"]:
            try:
                for basic in values["ocsp_vals"] or []:
                    ocsp_blobs.append(basic.dump())
                for crl in values["crl_vals"] or []:
                    crl_blobs.append(crl.dump())
            except Exception:  # noqa: BLE001 — malformed attribute, skip it
                continue
    return ocsp_blobs, crl_blobs


class PAdESVerifier(Verifier):
    def verify(self, path: Path, original_path: Path | None = None) -> VerifyResult:
        del original_path  # PAdES signatures are always self-contained
        from endesive.pdf import verify as pdfverify
        from endesive.pdf.verify import PDFVerifier

        from .pades_lt import read_dss
        from .pdf_coverage import analyse as analyse_coverage

        pdf_data = path.read_bytes()
        trusted_pem = [c.public_bytes(serialization.Encoding.PEM) for c in self.trusted_certs]

        with _silenced():
            results = pdfverify(pdf_data, trusted_pem or None)
            pv = PDFVerifier(pdf_data, trustedCerts=trusted_pem or None)
            pv.is_signed()  # populates pv.byte_ranges

        # Snapshot byte_ranges so we can re-point PDFVerifier at each one in turn.
        all_ranges = list(pv.byte_ranges)

        # A valid signature over *part* of a PDF is the incremental-update
        # trap: endesive happily reports hash + signature OK for the bytes the
        # /ByteRange covers and says nothing about what was appended after it.
        coverage = analyse_coverage(pdf_data, all_ranges) if all_ranges else None

        # LT validation material lives in the PDF's /DSS for PAdES (as opposed
        # to the CMS unsigned attrs CAdES uses), so read it once for the file.
        dss = read_dss(pdf_data)

        signers: list[SignerInfo] = []
        for idx, (hash_ok, sig_ok, _endesive_cert_ok) in enumerate(results):
            # `_endesive_cert_ok` comes from endesive's PolicyBuilder().build_client_verifier()
            # which is TLS-specific and rejects perfectly valid Italian qualified
            # signing certs that lack subjectAltName. We compute cert_trusted with
            # our own chain walker instead (same logic already used for TSA certs).
            info = SignerInfo(
                hash_valid=bool(hash_ok),
                signature_valid=bool(sig_ok),
            )
            try:
                pv.byte_ranges = [all_ranges[idx]]
                with _silenced():
                    decomposed = pv.decompose_signature()
                if decomposed:
                    # Not `_` for the unused slots: it would shadow the i18n
                    # function for the rest of this method (see the same trap
                    # in _verify_timestamp).
                    (signed_data, tspdata, _signed, cert, othercerts,
                     _hash_ok, _sig_ok) = decomposed
                    _record_signer_cert(info, cert)
                    info.cert_trusted = _verify_cert_chain(
                        cert, list(othercerts or []), self.trusted_certs,
                    )
                    if tspdata is not None:
                        sig_bytes = signed_data["signer_infos"][0]["signature"].native
                        _verify_timestamp(
                            tspdata, sig_bytes, self.tsa_trusted_certs, info,
                        )
                    # /DSS material first, plus anything the CMS carries itself.
                    attr_ocsp, attr_crl = revocation_values_from_signer(
                        signed_data["signer_infos"][0])
                    self._apply_revocation(
                        info, cert,
                        list(othercerts or []) + dss.certificates,
                        ocsp_blobs=list(dss.ocsp_responses) + attr_ocsp,
                        crl_blobs=list(dss.crls) + attr_crl,
                    )
            except Exception as ex:  # noqa: BLE001 — surface as soft error
                info.errors.append(_("could not decode the certificate: {ex}").format(ex=ex))
            signers.append(info)

        result = VerifyResult(signers=signers, coverage=coverage)
        if coverage is not None and coverage.modified:
            result.errors.append(coverage.describe())
        return result


class CAdESVerifier(Verifier):
    """Verify CMS / CAdES signatures (.p7m).

    Supports both modes:
      - enveloping (attached, typical Italian .p7m): content is embedded
      - detached: caller supplies the original file via `original_path`
    """

    # Cap recursion when a CMS payload happens to be itself another CMS
    # (re-enveloping / countersignature). 5 layers is well past any real-world
    # use; protects against pathological / hostile input.
    _MAX_NESTED_DEPTH = 5

    def verify(self, path: Path, original_path: Path | None = None) -> VerifyResult:
        p7m_bytes = path.read_bytes()
        external = original_path.read_bytes() if original_path is not None else None
        signers = self._verify_cms(p7m_bytes, external_data=external)
        if not signers:
            return VerifyResult(
                errors=[_("no SignerInfo found in the CMS structure")],
            )
        return VerifyResult(signers=signers)

    def _verify_cms(
        self,
        p7m_bytes: bytes,
        external_data: bytes | None = None,
        _depth: int = 0,
    ) -> list[SignerInfo]:
        """Verify every SignerInfo in a CMS SignedData, and if the encapsulated
        payload is itself a CMS SignedData (nested re-enveloping, common in
        countersignature workflows), descend into it so signers at every layer
        are reported.
        """
        from asn1crypto import cms as asn1cms
        from cryptography.x509 import load_der_x509_certificate

        if _depth > self._MAX_NESTED_DEPTH:
            return []

        try:
            ci = asn1cms.ContentInfo.load(p7m_bytes)
        except Exception:  # noqa: BLE001 — not a CMS structure, give up
            return []
        if ci["content_type"].native != "signed_data":
            return []
        signed_data = ci["content"]

        encap = signed_data["encap_content_info"]
        embedded = encap["content"]
        if embedded is not None and embedded.contents:
            datau = embedded.native if isinstance(embedded.native, bytes) else bytes(embedded)
        elif external_data is not None:
            datau = external_data
        else:
            return [SignerInfo(errors=[
                _("detached signature: the original file is required (original_path)")
            ])]

        trusted_pem = [
            c.public_bytes(serialization.Encoding.PEM) for c in self.trusted_certs
        ] or None

        all_certs: list[x509.Certificate] = []
        for asn1cert in signed_data["certificates"]:
            try:
                all_certs.append(load_der_x509_certificate(asn1cert.chosen.dump()))
            except Exception:  # noqa: BLE001 — best-effort, skip malformed
                continue

        signers: list[SignerInfo] = [
            self._verify_signer(si, signed_data, all_certs, datau, trusted_pem)
            for si in signed_data["signer_infos"]
        ]

        # Re-enveloping: if the payload is itself a CMS SignedData (typical
        # "I signed a .p7m again" workflow), verify its inner signers too.
        # External data only applies at the outermost layer.
        signers.extend(self._verify_cms(datau, _depth=_depth + 1))
        return signers

    def _verify_signer(
        self,
        signer_info,
        signed_data,
        all_certs: list[x509.Certificate],
        datau: bytes,
        trusted_pem,
    ) -> SignerInfo:
        """Hash / signature / chain / timestamp checks for a single SignerInfo.

        endesive's CMS verifier processes a single signer per call. To reuse
        it on multi-signer envelopes we rebuild a per-signer ContentInfo with
        just this SignerInfo and let endesive verify that.
        """
        from asn1crypto import cms as asn1cms
        from asn1crypto import core
        from endesive import verifier as endesive_verifier

        info = SignerInfo()
        leaf_cert: x509.Certificate | None = None
        other_certs: list[x509.Certificate] = []
        try:
            serial = signer_info["sid"].native["serial_number"]
            for cc in all_certs:
                if cc.serial_number == serial and leaf_cert is None:
                    leaf_cert = cc
                    _record_signer_cert(info, cc)
                else:
                    other_certs.append(cc)
        except Exception as ex:  # noqa: BLE001
            info.errors.append(_("could not decode the certificate: {ex}").format(ex=ex))

        try:
            sub_sd = signed_data.copy()
            sub_sd["signer_infos"] = asn1cms.SignerInfos([signer_info])
            sub_ci = asn1cms.ContentInfo({
                "content_type": "signed_data",
                "content": sub_sd,
            })
            with _silenced():
                hash_ok, sig_ok, _endesive_cert_ok = endesive_verifier.verify(
                    sub_ci.dump(), datau, trusted_pem
                )
            info.hash_valid = bool(hash_ok)
            info.signature_valid = bool(sig_ok)
            # `_endesive_cert_ok` uses build_client_verifier() which requires SAN
            # on the leaf — Italian qualified signing certs typically don't have
            # SAN, so we recompute cert_trusted with our own chain walker.
            if leaf_cert is not None:
                info.cert_trusted = _verify_cert_chain(
                    leaf_cert, other_certs, self.trusted_certs,
                )
        except Exception as ex:  # noqa: BLE001
            info.errors.append(_("verification failed: {ex}").format(ex=ex))

        # Per-signer timestamp token (RFC 3161 inside unsigned attrs).
        unsigned = signer_info["unsigned_attrs"]
        if unsigned is not None and not isinstance(unsigned, core.Void):
            for attr in unsigned:
                if attr["type"].native != "signature_time_stamp_token":
                    continue
                for value in attr["values"]:
                    if value["content_type"].native == "signed_data":
                        sig_bytes = signer_info["signature"].native
                        _verify_timestamp(
                            value["content"], sig_bytes,
                            self.tsa_trusted_certs, info,
                        )
                        break
                if info.timestamp:
                    break

        # Revocation last: whether a revocation invalidates the signature
        # depends on the timestamp parsed just above.
        ocsp_blobs, crl_blobs = revocation_values_from_signer(signer_info)
        self._apply_revocation(
            info, leaf_cert, other_certs,
            ocsp_blobs=ocsp_blobs, crl_blobs=crl_blobs,
        )

        return info


class XAdESVerifier(Verifier):
    """Verify XAdES/XMLDSig enveloped signatures inside .xml documents."""

    def verify(self, path: Path, original_path: Path | None = None) -> VerifyResult:
        del original_path  # XAdES enveloped signatures are self-contained
        from lxml import etree

        xml_bytes = path.read_bytes()
        try:
            root = etree.fromstring(xml_bytes)
        except Exception as ex:  # noqa: BLE001
            return VerifyResult(errors=[_("XML not readable: {ex}").format(ex=ex)])

        signatures = root.xpath("//*[local-name()='Signature']")
        if not signatures:
            return VerifyResult(errors=[_("XML signature not found (no ds:Signature)")])

        # The document digest is computed against the canonical form of the
        # document with *all* signatures stripped — same value for every
        # SignerInfo, so compute it once.
        root_wo_sig = copy.deepcopy(root)
        for sig in root_wo_sig.xpath("//*[local-name()='Signature']"):
            parent = sig.getparent()
            if parent is not None:
                parent.remove(sig)
        digest_doc = base64.b64encode(hashlib.sha256(
            etree.tostring(root_wo_sig, method="c14n")
        ).digest()).decode()

        signers = [
            self._verify_signature_element(sig, digest_doc) for sig in signatures
        ]
        return VerifyResult(signers=signers)

    def _verify_signature_element(self, signature, digest_doc: str) -> SignerInfo:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.x509 import load_der_x509_certificate
        from lxml import etree

        info = SignerInfo()
        leaf: x509.Certificate | None = None
        intermediates: list[x509.Certificate] = []

        try:
            # X509 chain is scoped to *this* signature element.
            cert_nodes = signature.xpath(".//*[local-name()='X509Certificate']/text()")
            if not cert_nodes:
                info.errors.append(_("no X.509 certificate found in the XML signature"))
                return info
            chain: list[x509.Certificate] = []
            for b64_cert in cert_nodes:
                der = base64.b64decode("".join(b64_cert.split()))
                chain.append(load_der_x509_certificate(der))
            leaf = chain[0]
            intermediates = chain[1:]
            _record_signer_cert(info, leaf)
        except Exception as ex:  # noqa: BLE001
            info.errors.append(_("XML signature not readable: {ex}").format(ex=ex))
            return info

        try:
            signed_info_nodes = signature.xpath("./*[local-name()='SignedInfo']")
            if not signed_info_nodes:
                info.errors.append(_("SignedInfo missing in the XML signature"))
                return info
            signed_info = signed_info_nodes[0]

            refs = signed_info.xpath("./*[local-name()='Reference']")
            digest_map = {}
            for ref in refs:
                uri = ref.get("URI", "")
                digest_nodes = ref.xpath("./*[local-name()='DigestValue']/text()")
                if digest_nodes:
                    digest_map[uri] = "".join(digest_nodes[0].split())

            if "" not in digest_map:
                info.errors.append(_("missing document reference"))
            elif digest_doc != digest_map[""]:
                info.errors.append(_("invalid document digest"))

            # SignedProperties is per-signature; find the one referenced by
            # this SignedInfo (matching the Id in the ref URI), not the first
            # SignedProperties in the document.
            sp_uri = next(
                (u for u in digest_map if u.startswith("#")), ""
            )
            if sp_uri:
                sp_id = sp_uri.lstrip("#")
                sp_nodes = signature.xpath(
                    ".//*[local-name()='SignedProperties'][@Id=$id]", id=sp_id,
                )
                if not sp_nodes:
                    info.errors.append(_("SignedProperties missing"))
                else:
                    digest_sp = base64.b64encode(hashlib.sha256(
                        etree.tostring(sp_nodes[0], method="c14n")
                    ).digest()).decode()
                    if digest_sp != digest_map[sp_uri]:
                        info.errors.append(_("invalid SignedProperties digest"))

            info.hash_valid = not any(
                "digest" in err.lower() or "reference" in err.lower()
                for err in info.errors
            )

            sig_method_nodes = signed_info.xpath("./*[local-name()='SignatureMethod']")
            method = ""
            if sig_method_nodes:
                method = sig_method_nodes[0].get("Algorithm", "")

            hash_algo = hashes.SHA256()
            if method.endswith("rsa-sha1"):
                # Verifying what someone else signed, not choosing an
                # algorithm: refusing here would report a valid old
                # signature as broken.
                hash_algo = hashes.SHA1()  # noqa: S303
            elif method.endswith("rsa-sha384"):
                hash_algo = hashes.SHA384()
            elif method.endswith("rsa-sha512"):
                hash_algo = hashes.SHA512()

            sig_value_nodes = signature.xpath("./*[local-name()='SignatureValue']/text()")
            if not sig_value_nodes:
                info.errors.append(_("SignatureValue missing"))
            else:
                sig_value = base64.b64decode("".join(sig_value_nodes[0].split()))
                signed_info_c14n = etree.tostring(signed_info, method="c14n")
                pub = leaf.public_key()
                if isinstance(pub, rsa.RSAPublicKey):
                    pub.verify(sig_value, signed_info_c14n, padding.PKCS1v15(), hash_algo)
                elif isinstance(pub, ec.EllipticCurvePublicKey):
                    pub.verify(sig_value, signed_info_c14n, ec.ECDSA(hash_algo))
                else:
                    raise ValueError(_("unsupported public key algorithm"))
                info.signature_valid = True
        except Exception as ex:  # noqa: BLE001
            info.signature_valid = False
            info.errors.append(_("XAdES cryptographic verification failed: {ex}").format(ex=ex))

        info.cert_trusted = _verify_cert_chain(leaf, intermediates, self.trusted_certs)
        if self.trusted_certs and not info.cert_trusted:
            info.errors.append(_("signer certificate chain is not trusted"))

        ocsp_blobs, crl_blobs = _xades_revocation_values(signature)
        self._apply_revocation(
            info, leaf, intermediates,
            ocsp_blobs=ocsp_blobs, crl_blobs=crl_blobs,
        )

        return info


def _xades_revocation_values(signature) -> tuple[list[bytes], list[bytes]]:
    """Read `xades:RevocationValues` out of one ds:Signature element.

    Namespace-agnostic on purpose: XAdES 1.3.2 and 1.4.1 differ in the
    namespace URI, and the element names are what identify the material.
    """
    def _decode(tag: str) -> list[bytes]:
        out: list[bytes] = []
        for node in signature.xpath(f".//*[local-name()='{tag}']/text()"):
            try:
                out.append(base64.b64decode("".join(node.split())))
            except Exception:  # noqa: BLE001 — skip an unreadable entry
                continue
        return out

    return _decode("EncapsulatedOCSPValue"), _decode("EncapsulatedCRLValue")
