# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Danilo Abbasciano <danilo@piumalab.org>
"""Signer abstractions for PAdES, CAdES and XAdES."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC
from enum import Enum
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa

from ..i18n import _
from .credentials import SigningCredential


class SignatureLevel(Enum):
    B = "B"     # Basic (BES) — firma semplice
    T = "T"     # con marca temporale TSA
    LT = "LT"   # Long-Term: include OCSP/CRL e cert. TSA
    LTA = "LTA" # Long-Term with Archive timestamp


class SignaturePosition(Enum):
    """Corner of the page where the visible PAdES stamp is drawn."""
    BOTTOM_RIGHT = "bottom-right"
    BOTTOM_LEFT = "bottom-left"
    TOP_RIGHT = "top-right"
    TOP_LEFT = "top-left"


@dataclass
class SignOptions:
    level: SignatureLevel = SignatureLevel.B
    tsa_url: str | None = None
    tsa_username: str | None = None
    tsa_password: str | None = None
    # PAdES-only: posizione/aspetto firma visibile (None = invisibile)
    visible: bool = False
    # 0-indexed page on which to draw the visible signature stamp.
    # Use -1 to target the last page.
    signature_page: int = 0
    signature_position: SignaturePosition = SignaturePosition.BOTTOM_RIGHT
    # When set, overrides `signature_position`: explicit box in PDF points
    # (x1, y1, x2, y2) with origin at bottom-left of the page. Used by the
    # graphical picker that lets the user draw a rectangle on a preview.
    signature_box: tuple[float, float, float, float] | None = None
    # Optional path to a PNG/JPG image; when set, the stamp shows the image
    # as a logo to the left of auto-generated text (CN, date, reason).
    signature_image: str | None = None
    reason: str | None = None
    location: str | None = None
    contact: str | None = None
    extra: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.level != SignatureLevel.B and not self.tsa_url:
            raise ValueError(_("level {level} requires a TSA URL").format(level=self.level.value))


def signer_display_name(subject) -> str:
    """The name to show in a visible signature, from an `x509.Name`.

    Italian qualified certificates put the holder's name in givenName
    (2.5.4.42) and surname (2.5.4.4), and use the CN for an identifier built
    from the fiscal code and the certificate serial —
    ``BBSDNL82T27I838U/6120043728575004.ISllNtx7…``. Neither the CN nor the
    full DN is readable by the person receiving the document, which is who
    the visible appearance is *for*, so the two name attributes win when the
    certificate carries them.

    Falls back to the CN, and then to the whole subject, so a certificate
    laid out differently still shows something rather than a blank line.
    """
    from cryptography.x509.oid import NameOID

    def first(oid) -> str:
        found = subject.get_attributes_for_oid(oid)
        return str(found[0].value).strip() if found else ""

    given, surname = first(NameOID.GIVEN_NAME), first(NameOID.SURNAME)
    if given and surname:
        return f"{given} {surname}"
    return given or surname or first(NameOID.COMMON_NAME) or subject.rfc4514_string()


def appearance_date(moment=None) -> str:
    """The timestamp as the visible signature shows it, in local time."""
    from datetime import datetime

    return (moment or datetime.now(UTC)).astimezone().strftime("%Y-%m-%d %H:%M %Z")


def appearance_lines(name: str, date: str, reason: str = "") -> list[str]:
    """The text of a visible signature, as the reader of the PDF sees it.

    The single source of truth for that text. It used to be written out
    three times — here, again for the logo variant via endesive's own
    `display` toggles, and a third time by the GUI preview — and the three
    had drifted: the preview showed the CN where the PDF showed the whole
    DN, and labelled the date with a hardcoded Italian string that ignored
    the user's language entirely.
    """
    lines = [
        _("Digitally signed by:"),
        name,
        _("Date: {date}").format(date=date),
    ]
    if reason:
        lines.append(_("Reason: {reason}").format(reason=reason))
    return lines


def _add_visible_appearance(dct, input_path, credential, options, signing_date_pdf):
    """Mutate the endesive signing dict to draw a visible appearance stamp.

    Selects the corner of `options.signature_page` per `options.signature_position`,
    sizes the box from the actual MediaBox of the target page (A4/Letter/...),
    and uses either text-only or text+logo appearance based on
    `options.signature_image`.
    """
    import io

    from endesive.pdf import PyPDF2

    # endesive bundles the legacy PyPDF2 1.26 API (PdfFileReader + getPage/mediaBox).
    pdf_bytes = input_path.read_bytes()
    reader = PyPDF2.PdfFileReader(io.BytesIO(pdf_bytes))
    n_pages = reader.getNumPages()
    if options.signature_page < 0:
        page_idx = n_pages - 1
    else:
        page_idx = max(0, min(options.signature_page, n_pages - 1))
    page = reader.getPage(page_idx)
    page_w = float(page.mediaBox.getWidth())
    page_h = float(page.mediaBox.getHeight())

    if options.signature_box is not None:
        # User-drawn box (from the graphical picker) — take it verbatim
        # after clamping to the page.
        bx1, by1, bx2, by2 = options.signature_box
        x1 = max(0.0, min(bx1, bx2))
        y1 = max(0.0, min(by1, by2))
        x2 = min(page_w, max(bx1, bx2))
        y2 = min(page_h, max(by1, by2))
    else:
        # ~70x28mm stamp (1 mm ≈ 2.835 pt) placed in the chosen corner.
        box_w, box_h, margin = 200.0, 80.0, 20.0
        pos = options.signature_position
        if pos is SignaturePosition.BOTTOM_RIGHT:
            x1, y1 = page_w - box_w - margin, margin
        elif pos is SignaturePosition.BOTTOM_LEFT:
            x1, y1 = margin, margin
        elif pos is SignaturePosition.TOP_RIGHT:
            x1, y1 = page_w - box_w - margin, page_h - box_h - margin
        elif pos is SignaturePosition.TOP_LEFT:
            x1, y1 = margin, page_h - box_h - margin
        else:
            x1, y1 = page_w - box_w - margin, margin  # safe default
        # Clamp to page in case of very small pages.
        x1 = max(margin, x1)
        y1 = max(margin, y1)
        x2 = min(page_w - margin, x1 + box_w)
        y2 = min(page_h - margin, y1 + box_h)

    dct.update({
        "sigflagsft": 132,
        "sigbutton": True,
        "sigpage": page_idx,
        "signaturebox": (x1, y1, x2, y2),
    })

    if options.signature_image:
        # Logo + auto-text (CN, date, reason) — Adobe-style appearance.
        # endesive's annotation layer wants either a file path (string) or a
        # PIL ImageFile from PIL.Image.open — passing an Image returned by
        # `.convert()` is rejected by its resolve_image helper. We hand it
        # the path so endesive owns the open/decode/colorspace handling.
        img_path = Path(options.signature_image)
        if not img_path.is_file():
            raise ValueError(_("image file not found: {path}").format(path=img_path))
        # `display` as a string becomes the whole text block (endesive's
        # pdf/cms.py: `if isinstance(toggles, str): sig["text"] = toggles`).
        # Handing over the finished text, rather than the ["CN", "date"]
        # toggles, is what keeps the logo variant saying the same thing as
        # the text-only one: endesive's toggles render the bare CN under
        # labels hardcoded in English, so the same certificate used to show
        # a different name depending on whether a logo was attached.
        # `labels` is deliberately absent: it only applies to the toggle
        # form, and endesive ignores it once `text` is set.
        dct["signature_appearance"] = {
            "icon": str(img_path),
            "display": _appearance_text(credential, options, signing_date_pdf),
            "border": 0,
            "outline": [0, 0, 0],
        }
    else:
        # Text-only stamp.
        dct["signature"] = _appearance_text(credential, options, signing_date_pdf)
        dct["text"] = {"wraptext": True, "fontsize": 8, "linespacing": 1.2}


def _appearance_text(credential, options, signing_date_pdf: str) -> str:
    """The stamp text, dated from the same instant the signature claims.

    The visible date used to come from a second `datetime.now()`, read a
    moment after the one written to the signature dictionary's /M entry, so
    across a minute boundary the stamp and the signature disagreed about
    when the document was signed.
    """
    return "\n".join(appearance_lines(
        signer_display_name(credential.certificate.subject),
        appearance_date(_parse_pdf_date(signing_date_pdf)),
        options.reason or "",
    ))


def _parse_pdf_date(value: str):
    """`D:YYYYMMDDHHMMSS+00'00'` back to a datetime, or None if unreadable."""
    from contextlib import suppress
    from datetime import datetime

    with suppress(ValueError, TypeError):
        return datetime.strptime(value[2:16], "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    return None


def _cades_signed_attrs(cert_der: bytes, signing_time):
    """Build the CAdES signed attributes, signing-time included.

    endesive's built-in `attrs=True` produces only content-type, message-digest
    and signing-certificate-v2: signing-time is commented out in its source. A
    CAdES-BES signature without it is rejected as non-compliant — ArubaSign
    reports "Signed-property SigningTime non presente o non aderente allo
    standard" and flags the signature as not meeting Decision (EU) 2015/1506.

    The attribute is covered by the signature, so it cannot be bolted on after
    the fact: we hand endesive the complete set instead (it accepts a function,
    called with the content digest, in place of `attrs=True`).

    *cert_der* must be the DER of the very certificate endesive signs with, so
    that signing-certificate-v2 refers to it. Careful with tokens: endesive
    ignores the certificate passed to `sign()` when an HSM is in play and uses
    `hsm.certificate()` instead — the caller resolves this.

    RFC 5652 requires UTCTime for dates before 2050, which is also what Italian
    verifiers expect; asn1crypto's `cms.Time` would otherwise be free to pick
    GeneralizedTime.
    """
    def build(signed_value):
        import hashlib

        from asn1crypto import algos, cms, core, tsp
        from asn1crypto import x509 as asn1x509

        cert = asn1x509.Certificate.load(cert_der)
        issuer_serial = tsp.IssuerSerial({
            "issuer": (asn1x509.GeneralName({"directory_name": cert.issuer}),),
            "serial_number": cert.serial_number,
        })
        signing_certificate_v2 = cms.CMSAttribute({
            "type": cms.CMSAttributeType("signing_certificate_v2"),
            "values": [
                tsp.SigningCertificateV2({
                    "certs": [
                        tsp.ESSCertIDv2({
                            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                            "cert_hash": hashlib.sha256(cert.dump()).digest(),
                            "issuer_serial": issuer_serial,
                        }),
                    ],
                }),
            ],
        })
        return [
            cms.CMSAttribute({
                "type": cms.CMSAttributeType("content_type"),
                "values": ("data",),
            }),
            cms.CMSAttribute({
                "type": cms.CMSAttributeType("signing_time"),
                "values": (cms.Time({"utc_time": core.UTCTime(signing_time)}),),
            }),
            cms.CMSAttribute({
                "type": cms.CMSAttributeType("message_digest"),
                "values": (signed_value,),
            }),
            signing_certificate_v2,
        ]

    return build


def _tsa_credentials(options: SignOptions) -> dict | None:
    """Build the credentials dict endesive expects (HTTP Basic Auth on TSA).

    Returns None when no auth is configured, so endesive sends the request
    without Authorization header (correct for public TSAs like FreeTSA).
    """
    if options.tsa_username and options.tsa_password:
        return {"username": options.tsa_username, "password": options.tsa_password}
    return None


# Reserving space for a PAdES signature is a guess made before the thing being
# measured exists: the slot goes into the PDF, then the CMS — chain, signed
# attributes, signature, and the timestamp token fetched afterwards — has to
# fit it. Measured on the smallest realistic case, a two-certificate test chain
# and a FreeTSA token, the finished CMS came to 7136 bytes: 1775 of chain, 4653
# of timestamp token, 708 of CMS structure. The fixed 8192 this code used until
# 0.3.1 left 1056 bytes of headroom for *that* case, and a real qualified chain
# (three certificates with long DNs, qcStatements and AIA/CRL extensions) plus
# a national QTSA token goes well past it — whereupon endesive raises a bare
# AssertionError and the signature cannot be produced at all.
#
# So: measure what can be measured (the chain), and be generous about what
# cannot (the token). The cost of over-reserving is bytes in the PDF; the cost
# of under-reserving is a signature that fails.
_SLOT_CMS_OVERHEAD = 4096      # CMS structure, signed attributes, signature
_SLOT_TIMESTAMP = 16384        # RFC 3161 token, which embeds the TSA's chain
_SLOT_FLOOR = 8192             # never reserve less than 0.3.0 did


def _signature_slot_size(credential: SigningCredential, *, with_timestamp: bool) -> int:
    """Bytes to reserve in the PDF for the finished CMS signature."""
    chain_bytes = 0
    for cert in (credential.certificate, *credential.chain):
        try:
            chain_bytes += len(cert.public_bytes(serialization.Encoding.DER))
        except Exception:  # noqa: BLE001 — a cert we cannot measure
            chain_bytes += 2048  # assume a large one rather than ignore it
    size = _SLOT_CMS_OVERHEAD + chain_bytes
    if with_timestamp:
        size += _SLOT_TIMESTAMP
    return max(size, _SLOT_FLOOR)


class Signer(ABC):
    """Sign a document, producing a signed artifact."""

    @abstractmethod
    def sign(
        self,
        input_path: Path,
        output_path: Path,
        credential: SigningCredential,
        options: SignOptions,
    ) -> Path:
        """Return the path to the signed file."""


class PAdESSigner(Signer):
    """PDF signature (ISO 32000 / ETSI EN 319 142). Level B and T."""

    def sign(self, input_path, output_path, credential, options):
        from datetime import datetime

        from endesive.pdf import cms

        if options.level not in (SignatureLevel.B, SignatureLevel.T, SignatureLevel.LT):
            raise NotImplementedError(
                _("signature level {level} not yet supported").format(level=options.level.value)
            )

        # The `D:` prefix is part of the PDF date syntax (ISO 32000,
        # D:YYYYMMDDHHmmSSOHH'mm'). endesive writes `signingdate` into /M
        # verbatim in the path we use (pdf/cms.py), unlike its other writer
        # which adds the prefix itself, so we have to supply it.
        signing_date = datetime.now(UTC).strftime("D:%Y%m%d%H%M%S+00'00'")
        dct = {
            "sigflags": 3,
            "contact": options.contact or "",
            "location": options.location or "",
            "signingdate": signing_date,
            "reason": options.reason or "",
        }
        # endesive's "exact-size" path doesn't handle TSA tokens reliably (the
        # token size can vary across requests, breaking the placeholder match).
        # Reserve a slot when timestamping is enabled. We also use the fixed
        # slot for HSM-backed signing: PIV "always-PIN" slots reject the
        # pre-sign pass that the exact-size path performs.
        slot = 0
        if options.tsa_url or credential.hsm is not None:
            slot = _signature_slot_size(credential, with_timestamp=bool(options.tsa_url))
            dct["aligned"] = slot

        if options.visible:
            _add_visible_appearance(dct, input_path, credential, options, signing_date)

        datau = input_path.read_bytes()
        try:
            datas = cms.sign(
                datau,
                dct,
                credential.private_key,
                credential.certificate,
                list(credential.chain),
                "sha256",
                hsm=credential.hsm,
                timestampurl=options.tsa_url,
                timestampcredentials=_tsa_credentials(options),
            )
        except AssertionError as ex:
            # endesive asserts that the finished CMS fits the reserved slot
            # (pdf/cms.py: `assert len(zeros) == len(contents)`), and the
            # assertion carries no message, so without this the user is shown
            # "Signing failed: " and nothing else. See _signature_slot_size.
            raise ValueError(
                _("the signature did not fit the {slot} bytes reserved for it in "
                  "the PDF. This usually means the certificate chain or the "
                  "timestamp token is larger than expected; please report the "
                  "issue with the certificate issuer and the TSA you used.")
                .format(slot=slot)
            ) from ex
        # First, write the T-level signed PDF. Then, for LT, append a DSS
        # dictionary via incremental update — leaves the existing signature
        # bytes (covered by /ByteRange) untouched.
        signed_pdf = datau + datas
        if options.level is SignatureLevel.LT:
            signed_pdf = self._add_lt_layer(signed_pdf, credential)
        output_path.write_bytes(signed_pdf)
        return output_path

    @staticmethod
    def _add_lt_layer(pdf_bytes: bytes, credential) -> bytes:
        """Append an ETSI EN 319 142 DSS dictionary with the signer chain
        and OCSP material. Best effort: missing AIA URLs degrade gracefully.
        """
        from .lt import gather_lt_material
        from .pades_lt import add_dss

        material = gather_lt_material(
            credential.certificate,
            starting_chain=list(credential.chain),
        )
        return add_dss(
            pdf_bytes,
            certificates=material.chain,
            ocsp_responses=material.ocsp_responses,
        )


class CAdESSigner(Signer):
    """CMS signature producing an enveloping .p7m (ETSI EN 319 122).

    endesive produces a detached CMS (the content lives outside the structure).
    The Italian .p7m convention is *enveloping*: the original file is embedded
    in `encap_content_info.content`. We post-process the detached CMS to embed
    the content, which is what tools like Dike, ArubaSign, and FirmaCerta expect.
    """

    def sign(self, input_path, output_path, credential, options):
        from datetime import datetime

        from asn1crypto import cms as asn1cms
        from asn1crypto import core
        from endesive import signer as endesive_signer

        if options.level not in (SignatureLevel.B, SignatureLevel.T, SignatureLevel.LT):
            raise NotImplementedError(
                _("signature level {level} not yet supported").format(level=options.level.value)
            )

        datau = input_path.read_bytes()
        if credential.hsm is not None:
            # endesive discards the certificate we pass when signing through a
            # token and uses `hsm.certificate()`, so signing-certificate-v2 has
            # to describe that one or it wouldn't match the signer.
            _keyid, cert_der = credential.hsm.certificate()
        else:
            cert_der = credential.certificate.public_bytes(serialization.Encoding.DER)
        detached = endesive_signer.sign(
            datau,
            credential.private_key,
            credential.certificate,
            list(credential.chain),
            "sha256",
            attrs=_cades_signed_attrs(cert_der, datetime.now(UTC)),
            hsm=credential.hsm,
            timestampurl=options.tsa_url,
            timestampcredentials=_tsa_credentials(options),
        )

        # Embed the content into the CMS structure to make it enveloping.
        ci = asn1cms.ContentInfo.load(detached)
        signed_data = ci["content"]
        # asn1crypto's CMS schema uses ContentInfo (PKCS#7-style) for the
        # encapsulated content info field, not EncapsulatedContentInfo.
        signed_data["encap_content_info"] = asn1cms.ContentInfo({
            "content_type": "data",
            "content": core.OctetString(datau),
        })

        out_bytes = ci.dump()

        if options.level is SignatureLevel.LT:
            out_bytes = self._add_lt_layer(out_bytes, credential)

        output_path.write_bytes(out_bytes)
        return output_path

    @staticmethod
    def _add_lt_layer(cms_bytes: bytes, credential) -> bytes:
        """Augment a T-level CAdES with long-term validation material.

        Walks the signer's chain via AIA caIssuers, fetches OCSP for every
        non-root cert, and embeds the result as id-aa-ets-certValues +
        id-aa-ets-revocationValues unsigned attrs. Network failures degrade
        gracefully: the LT envelope is added best-effort, the signature
        itself is unchanged.
        """
        from .lt import add_lt_attributes, gather_lt_material

        material = gather_lt_material(
            credential.certificate,
            starting_chain=list(credential.chain),
        )
        return add_lt_attributes(
            cms_bytes,
            certificates=material.chain,
            ocsp_responses=material.ocsp_responses,
        )


def _hash_by_name(name: str):
    """Map a hash name to a `cryptography` algorithm, for signing only.

    SHA-1 is deliberately absent. Signing is the one use where SHA-1 is
    genuinely broken — the attacker prepares two documents together and
    gets one of them signed, which a collision is enough for — and it is
    not acceptable for a qualified signature under ETSI TS 119 312. This
    used to carry a SHA-1 branch described as reachable "only if the
    caller asks for it explicitly"; no caller could, since every signing
    path hardcodes sha256. Verification still accepts SHA-1, on purpose:
    see SECURITY.md.
    """
    algo = name.lower()
    if algo == "sha256":
        return hashes.SHA256()
    if algo == "sha384":
        return hashes.SHA384()
    if algo == "sha512":
        return hashes.SHA512()
    raise ValueError(_("unsupported hash algorithm: {name}").format(name=name))


def _sign_raw(credential: SigningCredential, data: bytes, hashalgo: str) -> bytes:
    """Return raw signature bytes for XAdES signing callbacks."""
    if credential.hsm is not None:
        # Our PKCS#11 adapter ignores keyid (single active key per credential).
        return credential.hsm.sign(b"", data, hashalgo)

    pkey = credential.private_key
    if pkey is None:
        raise ValueError(_("private key not available"))

    h = _hash_by_name(hashalgo)
    if isinstance(pkey, rsa.RSAPrivateKey):
        return pkey.sign(data, padding.PKCS1v15(), h)
    if isinstance(pkey, ec.EllipticCurvePrivateKey):
        return pkey.sign(data, ec.ECDSA(h))
    if isinstance(pkey, dsa.DSAPrivateKey):
        return pkey.sign(data, h)

    raise ValueError(_("unsupported key type for XAdES: {kind!r}").format(kind=type(pkey)))


class XAdESSigner(Signer):
    """XAdES-BES enveloped XML signature (ETSI EN 319 132 baseline B)."""

    def sign(self, input_path, output_path, credential, options):
        from endesive.xades import BES
        from lxml import etree

        if options.level not in (SignatureLevel.B, SignatureLevel.T, SignatureLevel.LT):
            raise NotImplementedError(
                _("signature level {level} not yet supported").format(level=options.level.value)
            )

        xml_bytes = input_path.read_bytes()
        cert_der = credential.certificate.public_bytes(serialization.Encoding.DER)
        xades = BES()
        signed_tree = xades.enveloped(
            xml_bytes,
            credential.certificate,
            cert_der,
            lambda data, hashalgo: _sign_raw(credential, data, hashalgo),
            options.tsa_url,
            _tsa_credentials(options),
        )
        out_bytes = etree.tostring(signed_tree, encoding="UTF-8", xml_declaration=True)

        if options.level is SignatureLevel.LT:
            out_bytes = self._add_lt_layer(out_bytes, credential)
        output_path.write_bytes(out_bytes)
        return output_path

    @staticmethod
    def _add_lt_layer(xml_bytes: bytes, credential) -> bytes:
        """Augment a T-level XAdES with CertificateValues + RevocationValues
        (UnsignedSignatureProperties — outside the signed region of XMLDSig)."""
        from .lt import gather_lt_material
        from .xades_lt import add_lt_properties

        material = gather_lt_material(
            credential.certificate,
            starting_chain=list(credential.chain),
        )
        return add_lt_properties(
            xml_bytes,
            certificates=material.chain,
            ocsp_responses=material.ocsp_responses,
        )
