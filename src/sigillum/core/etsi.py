# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""The verification outcome expressed the way ETSI EN 319 102-1 says it.

Sigillum's own verdict is a boolean: `VerifyResult.all_valid`. That is the
right answer for "may I act on this document?", and it is what the exit code
and the GUI badge are built on. It is also the wrong vocabulary for talking
to anyone else, because every other European validator — the EU DSS, the
national ones built on it, the conformance checkers — reports a *main status
indication* with a *sub-indication*, and a boolean cannot be compared with
those.

This module adds that second vocabulary without touching the first. The
mapping is taken from ETSI EN 319 102-1 V1.4.1 (2024-06), Table 6, which is
the edition referenced by Commission Implementing Regulation (EU) 2025/1945.
Table 7 of the same document says which sub-indications can change on a later
run; that is carried here as `can_change_later`, because "come back with
revocation data" and "this will never be valid" are different advice.

**Where the two verdicts disagree, and why that is the point.**

The boolean is deliberately conservative: when Sigillum cannot establish
something, it refuses. EN 319 102-1 is epistemic: when it cannot establish
something it says INDETERMINATE and names what is missing. Two cases come
out differently, and in both the ETSI answer is the more informative one:

  * A B-level signature with a trusted chain and no revocation material at
    all. `all_valid` is True — nothing is known to be wrong. ETSI says
    INDETERMINATE/TRY_LATER, because a certificate nobody checked is not a
    certificate known to be good. The remedy is `--check-revocation`.
  * A revoked certificate with no trusted timestamp. `all_valid` is False —
    Sigillum refuses, because it cannot prove the signature predates the
    revocation. ETSI says INDETERMINATE/REVOKED_NO_POE, because it cannot
    prove it came *after* either. A proof of existence would settle it.

Neither of these is a bug in the boolean. They are the same facts read with
a different question in mind, and showing both is more honest than picking
one and hiding the other.

**What is deliberately not implemented.** Signature policies
(POLICY_PROCESSING_ERROR, SIGNATURE_POLICY_NOT_AVAILABLE), algorithm
expiry (CRYPTO_CONSTRAINTS_FAILURE and its NO_POE variant), timestamp
ordering between multiple timestamps (TIMESTAMP_ORDER_FAILURE) and CA
revocation (REVOKED_CA_NO_POE) are real rows of Table 6 that Sigillum has
no data for. They are listed in `SubIndication` so the vocabulary is
complete and so a future check has a name to return, but nothing in this
module ever produces them. A sub-indication Sigillum cannot justify is
worse than no sub-indication at all.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from ..i18n import _
from .revocation import RevocationStatus


class Indication(StrEnum):
    """Main status indication — EN 319 102-1 clause 5.1.1 and Table 5.

    The hyphen is part of the spelling in the standard, and these strings go
    into `--json` where another tool may compare them against its own.
    """

    TOTAL_PASSED = "TOTAL-PASSED"
    TOTAL_FAILED = "TOTAL-FAILED"
    INDETERMINATE = "INDETERMINATE"


class SubIndication(StrEnum):
    """Sub-indications of Table 6, spelled as the standard spells them.

    The full table is reproduced, including the rows Sigillum never returns
    (see the module docstring), so that the enum is the standard's list and
    not a subset someone has to diff against it.
    """

    # --- TOTAL-FAILED ------------------------------------------------------
    FORMAT_FAILURE = "FORMAT_FAILURE"
    HASH_FAILURE = "HASH_FAILURE"
    SIG_CRYPTO_FAILURE = "SIG_CRYPTO_FAILURE"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"
    NOT_YET_VALID = "NOT_YET_VALID"

    # --- INDETERMINATE -----------------------------------------------------
    SIG_CONSTRAINTS_FAILURE = "SIG_CONSTRAINTS_FAILURE"
    CHAIN_CONSTRAINTS_FAILURE = "CHAIN_CONSTRAINTS_FAILURE"
    CERTIFICATE_CHAIN_GENERAL_FAILURE = "CERTIFICATE_CHAIN_GENERAL_FAILURE"
    CRYPTO_CONSTRAINTS_FAILURE = "CRYPTO_CONSTRAINTS_FAILURE"
    POLICY_PROCESSING_ERROR = "POLICY_PROCESSING_ERROR"
    SIGNATURE_POLICY_NOT_AVAILABLE = "SIGNATURE_POLICY_NOT_AVAILABLE"
    TIMESTAMP_ORDER_FAILURE = "TIMESTAMP_ORDER_FAILURE"
    NO_SIGNING_CERTIFICATE_FOUND = "NO_SIGNING_CERTIFICATE_FOUND"
    NO_CERTIFICATE_CHAIN_FOUND = "NO_CERTIFICATE_CHAIN_FOUND"
    NO_CERTIFICATE_CHAIN_FOUND_NO_POE = "NO_CERTIFICATE_CHAIN_FOUND_NO_POE"
    REVOKED_NO_POE = "REVOKED_NO_POE"
    REVOKED_CA_NO_POE = "REVOKED_CA_NO_POE"
    OUT_OF_BOUNDS_NOT_REVOKED = "OUT_OF_BOUNDS_NOT_REVOKED"
    OUT_OF_BOUNDS_NO_POE = "OUT_OF_BOUNDS_NO_POE"
    REVOCATION_OUT_OF_BOUNDS_NO_POE = "REVOCATION_OUT_OF_BOUNDS_NO_POE"
    CRYPTO_CONSTRAINTS_FAILURE_NO_POE = "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
    NO_POE = "NO_POE"
    TRY_LATER = "TRY_LATER"
    SIGNED_DATA_NOT_FOUND = "SIGNED_DATA_NOT_FOUND"
    CUSTOM = "CUSTOM"


#: Table 7: the sub-indications for which rerunning the validation later, or
#: with more material, can produce a different answer. Everything else is as
#: final as an INDETERMINATE gets.
RETRYABLE: frozenset[SubIndication] = frozenset({
    SubIndication.CHAIN_CONSTRAINTS_FAILURE,
    SubIndication.CERTIFICATE_CHAIN_GENERAL_FAILURE,
    SubIndication.POLICY_PROCESSING_ERROR,
    SubIndication.SIGNATURE_POLICY_NOT_AVAILABLE,
    SubIndication.NO_SIGNING_CERTIFICATE_FOUND,
    SubIndication.NO_CERTIFICATE_CHAIN_FOUND,
    SubIndication.REVOKED_NO_POE,
    SubIndication.REVOKED_CA_NO_POE,
    SubIndication.OUT_OF_BOUNDS_NOT_REVOKED,
    SubIndication.OUT_OF_BOUNDS_NO_POE,
    SubIndication.CRYPTO_CONSTRAINTS_FAILURE_NO_POE,
    SubIndication.NO_POE,
    SubIndication.TRY_LATER,
})

#: Worst first. Used to fold several signers into one document-level answer.
_SEVERITY: dict[Indication, int] = {
    Indication.TOTAL_FAILED: 0,
    Indication.INDETERMINATE: 1,
    Indication.TOTAL_PASSED: 2,
}


@dataclass(frozen=True)
class EtsiStatus:
    """One signature's (or one document's) outcome in the standard's terms."""

    indication: Indication
    sub_indication: SubIndication | None = None
    #: Plain-language reason, translated. The standard requires the process
    #: to explain itself (Table 5); a bare token does not.
    reason: str = ""

    @property
    def can_change_later(self) -> bool:
        """Table 7: would more material, or more time, change this answer?"""
        return self.sub_indication in RETRYABLE

    def label(self) -> str:
        """`TOTAL-PASSED` or `INDETERMINATE (TRY_LATER)`, for display."""
        if self.sub_indication is None:
            return str(self.indication)
        return f"{self.indication} ({self.sub_indication})"

    def to_dict(self) -> dict:
        return {
            "indication": str(self.indication),
            "sub_indication": (
                str(self.sub_indication) if self.sub_indication else None
            ),
            "reason": self.reason,
            "can_change_later": self.can_change_later,
        }


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def status_for_signer(signer, *, now: datetime | None = None) -> EtsiStatus:
    """Map one `SignerInfo` onto Table 6.

    The order of the checks is the order of the standard's validation
    building blocks, and it matters: a document whose bytes were altered
    must be reported as HASH_FAILURE, not as "the certificate has expired",
    even when both are true. The first thing that fails is the thing to say.

    *now* is the validation time; it is injectable because whether a
    certificate is "currently expired" is a question whose answer changes by
    itself, and a test that cannot pin it is a test that breaks on a Tuesday.
    """
    moment = now or datetime.now(UTC)

    # 1. Cryptographic checks (clause 5.2.7). Nothing else is worth saying
    #    until these pass.
    if not signer.hash_valid:
        return EtsiStatus(
            Indication.TOTAL_FAILED, SubIndication.HASH_FAILURE,
            _("the signed bytes do not match the digest in the signature"),
        )
    if not signer.signature_valid:
        return EtsiStatus(
            Indication.TOTAL_FAILED, SubIndication.SIG_CRYPTO_FAILURE,
            _("the signature value does not verify with the signer's public key"),
        )

    # 2. Revocation (clause 5.2.5.4). TOTAL-FAILED/REVOKED needs *proof* that
    #    the signature came after the revocation; a trusted timestamp is that
    #    proof, and a claimed signing time is not. Without one the honest
    #    answer is "cannot tell", which is what REVOKED_NO_POE means — even
    #    though Sigillum's own boolean refuses the signature outright.
    revocation = signer.revocation
    poe = signer.timestamp if signer.timestamp_trusted else None
    if revocation.status is RevocationStatus.REVOKED:
        revoked_at = revocation.revoked_at
        if revocation.compromise:
            return EtsiStatus(
                Indication.TOTAL_FAILED, SubIndication.REVOKED,
                _("the key was compromised: the revocation applies to every "
                  "signature made with it, whenever it was made"),
            )
        if poe is None:
            return EtsiStatus(
                Indication.INDETERMINATE, SubIndication.REVOKED_NO_POE,
                _("the certificate is revoked and there is no trusted "
                  "timestamp placing the signature before the revocation"),
            )
        if revoked_at is not None and _as_utc(poe) >= _as_utc(revoked_at):
            return EtsiStatus(
                Indication.TOTAL_FAILED, SubIndication.REVOKED,
                _("the trusted timestamp places the signature after the "
                  "revocation"),
            )
        # A trusted timestamp before the revocation: the signature stands.

    # 3. Chain building (clause 5.2.6). No path to a trust anchor is not a
    #    failure of the signature, it is a gap in what we were given.
    if not signer.cert_trusted:
        return EtsiStatus(
            Indication.INDETERMINATE, SubIndication.NO_CERTIFICATE_CHAIN_FOUND,
            _("no certificate chain to a trusted anchor could be built"),
        )

    # 4. Validity window of the signing certificate against the best
    #    available signature time (clause 5.2.5.3). With a trusted timestamp
    #    there is proof and the answer is final; without one, all that can be
    #    said is that the certificate is out of bounds *now*.
    out_of_bounds = _validity_status(signer, poe, moment)
    if out_of_bounds is not None:
        return out_of_bounds

    # 5. Everything checked passes, but a certificate nobody asked about is
    #    not a certificate known to be good.
    if revocation.status is RevocationStatus.NOT_CHECKED:
        return EtsiStatus(
            Indication.INDETERMINATE, SubIndication.TRY_LATER,
            _("no revocation information: the signature carries none and none "
              "was fetched (use --check-revocation)"),
        )
    if revocation.status in (RevocationStatus.UNKNOWN, RevocationStatus.UNAVAILABLE):
        return EtsiStatus(
            Indication.INDETERMINATE, SubIndication.TRY_LATER,
            _("the revocation status could not be established: {detail}").format(
                detail=revocation.describe()),
        )

    return EtsiStatus(
        Indication.TOTAL_PASSED, None,
        _("every check prescribed by the validation policy passed"),
    )


def _validity_status(signer, poe: datetime | None, moment: datetime) -> EtsiStatus | None:
    """EXPIRED / NOT_YET_VALID / OUT_OF_BOUNDS_*, or None when in bounds.

    Returns None — rather than guessing — when the certificate's validity
    window could not be read at all.
    """
    not_before = getattr(signer, "not_before", None)
    not_after = getattr(signer, "not_after", None)
    if not_before is None or not_after is None:
        return None
    not_before, not_after = _as_utc(not_before), _as_utc(not_after)

    if poe is not None:
        at = _as_utc(poe)
        if at > not_after:
            return EtsiStatus(
                Indication.TOTAL_FAILED, SubIndication.EXPIRED,
                _("the trusted timestamp places the signature after the "
                  "certificate expired on {when}").format(when=not_after.isoformat()),
            )
        if at < not_before:
            return EtsiStatus(
                Indication.TOTAL_FAILED, SubIndication.NOT_YET_VALID,
                _("the trusted timestamp places the signature before the "
                  "certificate became valid on {when}").format(
                      when=not_before.isoformat()),
            )
        return None

    # No proof of existence: the certificate being out of bounds *now* says
    # nothing about when the signature was made, which is exactly the
    # distinction OUT_OF_BOUNDS_* exists to express.
    if not_before <= moment <= not_after:
        return None
    known_good = signer.revocation.status is RevocationStatus.GOOD
    if known_good:
        return EtsiStatus(
            Indication.INDETERMINATE, SubIndication.OUT_OF_BOUNDS_NOT_REVOKED,
            _("the certificate is outside its validity window and there is no "
              "trusted timestamp, but it is known not to be revoked"),
        )
    return EtsiStatus(
        Indication.INDETERMINATE, SubIndication.OUT_OF_BOUNDS_NO_POE,
        _("the certificate is outside its validity window and there is no "
          "trusted timestamp placing the signature inside it"),
    )


def status_for_document(result, *, now: datetime | None = None) -> EtsiStatus:
    """Fold a whole `VerifyResult` into one status.

    Two rules. A document-wide problem outranks any individual signature,
    because a signature that is impeccable over bytes somebody has since
    changed is not a reason to call the document validated. Otherwise the
    worst signature wins: TOTAL-FAILED beats INDETERMINATE beats
    TOTAL-PASSED.
    """
    if not result.signers:
        # EN 319 102-1 has no row for "there is nothing to validate": its
        # process takes a signature as input. FORMAT_FAILURE is the nearest
        # true statement — parsing produced no signature the cryptographic
        # building block could process. (The EU DSS invents a non-standard
        # NO_SIGNATURE_FOUND indication for this case; inventing one here
        # would defeat the purpose of speaking the standard's vocabulary.)
        return EtsiStatus(
            Indication.TOTAL_FAILED, SubIndication.FORMAT_FAILURE,
            _("no signature was found in the file"),
        )

    coverage = getattr(result, "coverage", None)
    if coverage is not None and coverage.modified:
        return EtsiStatus(
            Indication.INDETERMINATE, SubIndication.SIG_CONSTRAINTS_FAILURE,
            _("the signatures do not cover the whole document: {detail}").format(
                detail=coverage.describe()),
        )

    per_signer = [status_for_signer(s, now=now) for s in result.signers]
    return min(per_signer, key=lambda s: _SEVERITY[s.indication])
