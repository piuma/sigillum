# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Encryption roundtrip tests — symmetric (AES-GCM) and asymmetric (CMS)."""
from __future__ import annotations

import base64
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fixtures import write_fixture_files

from sigillum.core.credentials import FileProvider
from sigillum.core.crypto import (
    SYMMETRIC_NAMES,
    decrypt_asymmetric,
    decrypt_symmetric,
    detect_format,
    encrypt_asymmetric,
    encrypt_symmetric,
)

SAMPLE = b"Contenuto da cifrare.\n" + b"x" * 4096 + b"\nFine.\n"


def test_symmetric_roundtrip_all_algorithms():
    for algo in SYMMETRIC_NAMES:
        blob = encrypt_symmetric(SAMPLE, "passw0rd!", algorithm=algo)
        assert blob.startswith(b"SIGILLUM"), f"{algo}: header mancante"
        # Ciphertext must be different from plaintext.
        assert SAMPLE not in blob, f"{algo}: il plaintext appare nel cifrato"
        # Detect should return symmetric.
        assert detect_format(blob) == "symmetric"
        # Roundtrip.
        recovered = decrypt_symmetric(blob, "passw0rd!")
        assert recovered == SAMPLE, f"{algo}: roundtrip non identico"
        print(f"OK {algo}: {len(blob)} byte (+{len(blob) - len(SAMPLE)} overhead)")


# Until version 2 the container was AES-CBC with PKCS#7 padding and no
# authentication tag, so a wrong password was noticed only when the garbage it
# produced failed to parse as padding — about 255 times out of 256. These
# tests asserted the rejection outright, so they failed roughly one run in
# 256; one of them finally did, in CI, on Python 3.13, and they were weakened
# to assert only that the plaintext never came back.
#
# Version 2 is AES-GCM, so the guarantee is now absolute and they assert it
# again. The weaker claim is kept below for version 1 files, which are still
# read and still carry the old limitation.

def test_symmetric_wrong_password_is_always_rejected():
    """No probability left: a wrong password fails the GCM tag, full stop."""
    blob = encrypt_symmetric(SAMPLE, "rightpass")
    for i in range(32):
        try:
            decrypt_symmetric(blob, f"wrongpass{i}")
        except ValueError as ex:
            assert "password" in str(ex).lower() or "tamper" in str(ex).lower()
        else:
            raise AssertionError(f"wrong password {i} was accepted")


def test_symmetric_tampering_is_always_detected():
    """Every byte of the container is covered, header included.

    The header is passed to GCM as associated data, so this also pins the
    thing that makes the format honest about itself: an attacker cannot
    change what the file claims to be — its salt or nonce — any more than
    they can change its content.
    """
    blob = encrypt_symmetric(SAMPLE, "passw0rd")
    # salt, nonce, tag, and a byte in the middle of the ciphertext
    offsets = [17, len(b"SIGILLUM") + 2 + 7 + 16, len(blob) - 1, len(blob) // 2]
    for off in offsets:
        altered = bytearray(blob)
        altered[off] ^= 0x01
        try:
            decrypt_symmetric(bytes(altered), "passw0rd")
        except ValueError:
            continue
        raise AssertionError(f"a flipped bit at offset {off} went undetected")


def test_the_iv_trick_that_worked_on_version_1_no_longer_does():
    """The attack that justified this format change, pinned as a test.

    In CBC the first plaintext block is `D(C1) xor IV`, and the IV sits in
    the clear in the header — so without knowing the password an attacker
    could flip chosen bits of the first block and decryption returned the
    altered text with no error. GCM's nonce is covered by the tag.
    """
    original = b"Pagare a Mario Rossi EUR 1000,00 entro il 31/01/2027."
    blob = encrypt_symmetric(original, "pw")
    nonce_at = len(b"SIGILLUM") + 2 + len(b"AES-256") + 16
    altered = bytearray(blob)
    wanted = b"Pagare a Ivan Or"
    for i in range(12):
        altered[nonce_at + i] ^= original[i] ^ wanted[i]
    try:
        got = decrypt_symmetric(bytes(altered), "pw")
    except ValueError:
        return
    raise AssertionError(f"the forged container decrypted to {got!r}")


# ---------------------------------------------------------------------------
# Version 1 containers: read-only, and still unauthenticated
# ---------------------------------------------------------------------------

# Written by Sigillum 0.2.5, not reconstructed here: a compatibility test that
# builds its own input tests this file's idea of the old format rather than
# the old format. All four decrypt to V1_SAMPLE under V1_PASSWORD.
V1_PASSWORD = "password-di-prova"
V1_SAMPLE = b"contenuto scritto da Sigillum 0.2.5, in formato v1"
V1_CONTAINERS = {
    "3DES": (
        "U0lHSUxMVU0BBDNERVM5YyhGTBg747MPsqJb6dOUr1gQDXnsZ+3SeAJxafLpzflEczei"
        "ZYilivm6BQY2yWlE3oskJ4nyNuE15Y68kSFzF9K4efAvgVL/eOUQH6cUhg=="
    ),
    "AES-128": (
        "U0lHSUxMVU0BB0FFUy0xMjjYCgyyhuWTaE/gny7zjua+0fgYAuVnVyENF9z++UnsAARh"
        "nQzRw9jqF6InqpxbSeQvzkGVPqHPm6RJKVuyb6X4UZJd5b6Uysc8QGeVipJxES26hssT"
        "tQ+tQN3B8EEt/3k="
    ),
    "AES-256": (
        "U0lHSUxMVU0BB0FFUy0yNTaYncQRIN1o61YbttitNRp5BnzGVZsJhnUkC7JCcDkvhGw5"
        "YDs6SX7qrax08JVz60mOt8CaqCKJ8ZMuFPkDlDR++DqKmMWprrqnUv27YN5+hclgMcRR"
        "lc6IchFO5x7PJWQ="
    ),
    "Blowfish": (
        "U0lHSUxMVU0BCEJsb3dmaXNoxHgvssxAnz76X11jH/IoevUbJWoUHkBXXIbA26UrA111"
        "lZHnlZlq929BNnsZDDym07e1zjFUsRICGJ87jhsqjLpYvLFmyTXKGUAe9q0wwio="
    ),
}


def test_version_1_containers_still_open():
    """0.2.x files keep working, 3DES and Blowfish included."""
    for algo, b64 in V1_CONTAINERS.items():
        blob = base64.b64decode(b64)
        assert blob[len(b"SIGILLUM")] == 1, f"{algo}: not a version 1 fixture"
        assert detect_format(blob) == "symmetric", f"{algo}: not detected"
        assert decrypt_symmetric(blob, V1_PASSWORD) == V1_SAMPLE, (
            f"{algo}: a container written by 0.2.5 no longer decrypts"
        )


def test_version_1_is_read_only():
    """The retired ciphers cannot be written again, under any spelling."""
    for algo in ("3DES", "Blowfish"):
        try:
            encrypt_symmetric(SAMPLE, "pw", algorithm=algo)
        except ValueError as ex:
            assert algo in str(ex)
        else:
            raise AssertionError(f"{algo} can still be written")
    assert "3DES" not in SYMMETRIC_NAMES
    assert "Blowfish" not in SYMMETRIC_NAMES


def test_everything_written_now_is_version_2():
    for algo in SYMMETRIC_NAMES:
        blob = encrypt_symmetric(SAMPLE, "pw", algorithm=algo)
        assert blob[len(b"SIGILLUM")] == 2, f"{algo}: wrong version byte"


def test_version_1_remains_unauthenticated():
    """Not a wish, a fact — and the reason v1 files are worth replacing.

    If this ever starts failing because tampering *is* detected, the v1 path
    has quietly changed and the claim in SECURITY.md needs revisiting.
    """
    blob = bytearray(base64.b64decode(V1_CONTAINERS["AES-256"]))
    iv_at = len(b"SIGILLUM") + 2 + len(b"AES-256") + 16
    blob[iv_at] ^= 0x01          # flips bits in the first plaintext block
    got = decrypt_symmetric(bytes(blob), V1_PASSWORD)
    assert got != V1_SAMPLE, "the flip did not change anything"
    assert len(got) == len(V1_SAMPLE), (
        "a CBC IV flip should alter the first block and nothing else"
    )


def test_asymmetric_roundtrip_with_pkcs12():
    """Encrypt to a PKCS#12 cert, decrypt with its private key."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        _pdf, p12, _chain = write_fixture_files(tmp, password="test")
        cred = FileProvider(p12).unlock(str(p12), "test")

        blob = encrypt_asymmetric(SAMPLE, cred.certificate)
        # The container starts with an ASN.1 SEQUENCE tag.
        assert blob.startswith(b"\x30")
        assert detect_format(blob) == "asymmetric"
        # CMS marker for EnvelopedData: OID 1.2.840.113549.1.7.3 encodes as
        # \x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03 — assert it's present.
        assert b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03" in blob

        recovered = decrypt_asymmetric(blob, cred)
        assert recovered == SAMPLE
        print(f"OK asymmetric roundtrip: {len(blob)} byte")


def test_asymmetric_with_wrong_cert_fails():
    """Encrypt to cert A, try to decrypt with cred B → rifiuta."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        # Two independent PKI sets.
        _pdf_a, p12_a, _chain_a = write_fixture_files(tmp, password="test")
        Path(p12_a).rename(tmp / "a.p12")
        (tmp / "b").mkdir()
        _pdf_b, p12_b, _chain_b = write_fixture_files(tmp / "b", password="test")

        cred_a = FileProvider(tmp / "a.p12").unlock(str(tmp / "a.p12"), "test")
        cred_b = FileProvider(p12_b).unlock(str(p12_b), "test")

        blob = encrypt_asymmetric(SAMPLE, cred_a.certificate)
        try:
            decrypt_asymmetric(blob, cred_b)
        except ValueError as ex:
            assert "recipient" in str(ex).lower() or "not encrypted for" in str(ex).lower()
            print(f"OK wrong-cert rejected: {ex}")
        else:
            raise AssertionError("decryption with wrong cert should have failed")


def test_detect_format_unknown():
    assert detect_format(b"not encrypted") == "unknown"
    assert detect_format(b"\x30\x82\x01\x00") == "unknown"  # ASN.1 but not enveloped
    print("OK unknown format detected")


if __name__ == "__main__":
    test_symmetric_roundtrip_all_algorithms()
    test_symmetric_wrong_password_is_always_rejected()
    test_symmetric_tampering_is_always_detected()
    test_the_iv_trick_that_worked_on_version_1_no_longer_does()
    test_version_1_containers_still_open()
    test_version_1_is_read_only()
    test_everything_written_now_is_version_2()
    test_version_1_remains_unauthenticated()
    test_asymmetric_roundtrip_with_pkcs12()
    test_asymmetric_with_wrong_cert_fails()
    test_detect_format_unknown()
    print("\nTutti i test crypto passati.")
