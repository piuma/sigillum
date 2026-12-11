# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Tests for the ETSI EN 319 102-1 view of a verification result.

`tests/test_vectors.py` already asserts the status of every vector in the
corpus, end to end through the real verifiers. This file covers what the
corpus cannot reach without a time machine or a second PKI: an expired
certificate, one not yet valid, a revocation with and without a proof of
existence, and the precedence between checks that fail at the same time.

Everything here builds `SignerInfo` by hand. That is deliberate — the
question is whether the *mapping* is right, and a test that first has to
produce a signature from a certificate that expired last year would be
testing the fixture.
"""
from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sigillum.core.etsi import (
    RETRYABLE,
    EtsiStatus,
    Indication,
    SubIndication,
    status_for_document,
    status_for_signer,
)
from sigillum.core.revocation import RevocationInfo, RevocationStatus
from sigillum.core.verifier import SignerInfo, VerifyResult

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)


def signer(**kwargs) -> SignerInfo:
    """A signer that passes every check, so each test states only its own case."""
    defaults = dict(
        subject="CN=Test", issuer="CN=Test CA", serial="01",
        hash_valid=True, signature_valid=True, cert_trusted=True,
        not_before=NOW - timedelta(days=365),
        not_after=NOW + timedelta(days=365),
        revocation=RevocationInfo(
            status=RevocationStatus.GOOD, source="embedded-ocsp"),
    )
    defaults.update(kwargs)
    return SignerInfo(**defaults)


def status(**kwargs) -> EtsiStatus:
    return status_for_signer(signer(**kwargs), now=NOW)


def revoked(when: datetime, reason: str = "unspecified") -> RevocationInfo:
    """Reasons are spelled as asn1crypto hands them back: `key_compromise`,
    not `keyCompromise`. `RevocationInfo.compromise` matches on those exact
    strings, so a camelCase reason silently stops being retroactive."""
    return RevocationInfo(
        status=RevocationStatus.REVOKED, source="embedded-ocsp",
        revoked_at=when, reason=reason,
    )


# --- the happy path --------------------------------------------------------

def test_everything_checked_is_total_passed():
    result = status()
    assert result.indication is Indication.TOTAL_PASSED
    assert result.sub_indication is None
    assert result.can_change_later is False


# --- cryptographic failures: TOTAL-FAILED ---------------------------------

def test_broken_digest_is_hash_failure():
    result = status(hash_valid=False)
    assert result.indication is Indication.TOTAL_FAILED
    assert result.sub_indication is SubIndication.HASH_FAILURE


def test_bad_signature_value_is_sig_crypto_failure():
    result = status(signature_valid=False)
    assert result.indication is Indication.TOTAL_FAILED
    assert result.sub_indication is SubIndication.SIG_CRYPTO_FAILURE


def test_the_digest_is_reported_before_anything_else():
    """Precedence, not preference.

    A document that was altered *and* whose certificate is untrusted *and*
    expired has three true statements to make about it. The standard runs
    the cryptographic checks first, and saying "untrusted CA" about a file
    somebody edited would send the user to fix the wrong thing.
    """
    result = status(
        hash_valid=False, signature_valid=False, cert_trusted=False,
        not_after=NOW - timedelta(days=1),
        revocation=revoked(NOW - timedelta(days=30), "key_compromise"),
    )
    assert result.sub_indication is SubIndication.HASH_FAILURE


# --- revocation ------------------------------------------------------------

def test_revoked_without_a_trusted_timestamp_is_indeterminate():
    """REVOKED_NO_POE, not REVOKED.

    TOTAL-FAILED/REVOKED requires proof that the signature came *after* the
    revocation (Table 6). With no trusted timestamp there is no proof either
    way, and the standard says so rather than guessing.
    """
    result = status(revocation=revoked(NOW - timedelta(days=10)))
    assert result.indication is Indication.INDETERMINATE
    assert result.sub_indication is SubIndication.REVOKED_NO_POE
    assert result.can_change_later is True


def test_revoked_with_a_timestamp_after_the_revocation_is_total_failed():
    result = status(
        revocation=revoked(NOW - timedelta(days=10)),
        timestamp=NOW - timedelta(days=5),
        timestamp_trusted=True,
    )
    assert result.indication is Indication.TOTAL_FAILED
    assert result.sub_indication is SubIndication.REVOKED


def test_revoked_after_a_trusted_timestamp_still_passes():
    """Revocation is not retroactive: the signature predates it and stands."""
    result = status(
        revocation=revoked(NOW - timedelta(days=5)),
        timestamp=NOW - timedelta(days=30),
        timestamp_trusted=True,
    )
    assert result.indication is Indication.TOTAL_PASSED


def test_an_untrusted_timestamp_is_not_a_proof_of_existence():
    """Only a *verified* TSA token counts; an unchecked one proves nothing."""
    result = status(
        revocation=revoked(NOW - timedelta(days=5)),
        timestamp=NOW - timedelta(days=30),
        timestamp_trusted=False,
    )
    assert result.sub_indication is SubIndication.REVOKED_NO_POE


@pytest.mark.parametrize(
    "reason", ["key_compromise", "ca_compromise", "aa_compromise"])
def test_a_compromise_is_retroactive_and_beats_any_timestamp(reason):
    result = status(
        revocation=revoked(NOW - timedelta(days=5), reason),
        timestamp=NOW - timedelta(days=365),
        timestamp_trusted=True,
    )
    assert result.indication is Indication.TOTAL_FAILED
    assert result.sub_indication is SubIndication.REVOKED


# --- chain -----------------------------------------------------------------

def test_no_path_to_a_trust_anchor_is_indeterminate_not_failed():
    """An unknown CA is a gap in what we were given, not a broken signature."""
    result = status(cert_trusted=False)
    assert result.indication is Indication.INDETERMINATE
    assert result.sub_indication is SubIndication.NO_CERTIFICATE_CHAIN_FOUND
    assert result.can_change_later is True


def test_revocation_is_decided_before_the_chain():
    """A revoked certificate is worth saying even when the CA is unknown."""
    result = status(
        cert_trusted=False,
        revocation=revoked(NOW - timedelta(days=5), "key_compromise"),
    )
    assert result.sub_indication is SubIndication.REVOKED


# --- validity window -------------------------------------------------------

def test_expired_needs_a_timestamp_to_be_proven():
    result = status(
        not_after=NOW - timedelta(days=30),
        timestamp=NOW - timedelta(days=1),
        timestamp_trusted=True,
    )
    assert result.indication is Indication.TOTAL_FAILED
    assert result.sub_indication is SubIndication.EXPIRED


def test_not_yet_valid_needs_a_timestamp_to_be_proven():
    result = status(
        not_before=NOW - timedelta(days=1),
        timestamp=NOW - timedelta(days=30),
        timestamp_trusted=True,
    )
    assert result.indication is Indication.TOTAL_FAILED
    assert result.sub_indication is SubIndication.NOT_YET_VALID


def test_a_timestamp_inside_the_window_is_not_a_problem():
    result = status(
        not_after=NOW - timedelta(days=30),
        timestamp=NOW - timedelta(days=60),
        timestamp_trusted=True,
    )
    assert result.indication is Indication.TOTAL_PASSED


def test_expired_now_without_a_timestamp_is_out_of_bounds_not_revoked():
    """The everyday case: a B-level signature read after the cert expired.

    Nothing is wrong with the signature; what is missing is any proof of
    *when* it was made. OUT_OF_BOUNDS_NOT_REVOKED says exactly that, and is
    the reason -T and -LT levels exist.
    """
    result = status(not_after=NOW - timedelta(days=1))
    assert result.indication is Indication.INDETERMINATE
    assert result.sub_indication is SubIndication.OUT_OF_BOUNDS_NOT_REVOKED


def test_expired_now_with_no_revocation_answer_is_out_of_bounds_no_poe():
    result = status(
        not_after=NOW - timedelta(days=1),
        revocation=RevocationInfo(status=RevocationStatus.NOT_CHECKED),
    )
    assert result.sub_indication is SubIndication.OUT_OF_BOUNDS_NO_POE


def test_an_unreadable_validity_window_is_not_guessed_at():
    """No dates, no claim. Silence beats an invented sub-indication."""
    result = status(not_before=None, not_after=None)
    assert result.indication is Indication.TOTAL_PASSED


# --- revocation that was never established ---------------------------------

def test_no_revocation_material_at_all_is_try_later():
    """The case that makes this module worth having.

    `all_valid` says True here — nothing is known to be wrong. The standard
    says INDETERMINATE, because a certificate nobody asked about is not a
    certificate known to be good.
    """
    plain = signer(revocation=RevocationInfo(status=RevocationStatus.NOT_CHECKED))
    assert plain.valid is True
    result = status_for_signer(plain, now=NOW)
    assert result.indication is Indication.INDETERMINATE
    assert result.sub_indication is SubIndication.TRY_LATER
    assert "--check-revocation" in result.reason


@pytest.mark.parametrize(
    "state", [RevocationStatus.UNKNOWN, RevocationStatus.UNAVAILABLE])
def test_a_revocation_check_that_failed_is_try_later(state):
    result = status(revocation=RevocationInfo(status=state, source="ocsp"))
    assert result.sub_indication is SubIndication.TRY_LATER
    assert result.can_change_later is True


# --- document level --------------------------------------------------------

def test_no_signature_at_all_is_format_failure():
    result = status_for_document(VerifyResult(signers=[]), now=NOW)
    assert result.indication is Indication.TOTAL_FAILED
    assert result.sub_indication is SubIndication.FORMAT_FAILURE


def test_the_worst_signer_decides_the_document():
    good = signer()
    bad = signer(hash_valid=False)
    result = status_for_document(VerifyResult(signers=[good, bad]), now=NOW)
    assert result.indication is Indication.TOTAL_FAILED
    assert result.sub_indication is SubIndication.HASH_FAILURE


def test_a_modified_document_outranks_an_impeccable_signature():
    """A signature over bytes somebody has since changed validates nothing."""
    class FakeCoverage:
        modified = True

        @staticmethod
        def describe():
            return "4 of 9 bytes"

    result = status_for_document(
        VerifyResult(signers=[signer()], coverage=FakeCoverage()), now=NOW)
    assert result.indication is Indication.INDETERMINATE
    assert result.sub_indication is SubIndication.SIG_CONSTRAINTS_FAILURE
    assert "4 of 9 bytes" in result.reason


# --- the vocabulary itself -------------------------------------------------

def test_the_labels_are_the_standards_own_spelling():
    """These strings go into --json for another validator to compare."""
    assert str(Indication.TOTAL_PASSED) == "TOTAL-PASSED"
    assert str(SubIndication.REVOKED_NO_POE) == "REVOKED_NO_POE"
    assert EtsiStatus(Indication.TOTAL_PASSED).label() == "TOTAL-PASSED"
    assert EtsiStatus(
        Indication.INDETERMINATE, SubIndication.TRY_LATER,
    ).label() == "INDETERMINATE (TRY_LATER)"


def test_every_retryable_entry_is_a_real_sub_indication():
    assert set(SubIndication) >= RETRYABLE


def test_total_failed_sub_indications_are_never_retryable():
    """Table 7 only lists INDETERMINATE rows: a proven failure stays proven."""
    final = {
        SubIndication.FORMAT_FAILURE, SubIndication.HASH_FAILURE,
        SubIndication.SIG_CRYPTO_FAILURE, SubIndication.REVOKED,
        SubIndication.EXPIRED, SubIndication.NOT_YET_VALID,
    }
    assert not (final & RETRYABLE)


def test_to_dict_is_json_shaped():
    payload = status().to_dict()
    assert set(payload) == {
        "indication", "sub_indication", "reason", "can_change_later"}
    assert payload["indication"] == "TOTAL-PASSED"
    assert payload["sub_indication"] is None
