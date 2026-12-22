"""X.509 certificate identity + issuer linking for ADCS structural edges.

The only module that imports ``cryptography``. Callers import it lazily (only
when a collection actually contains CA objects), so there is no import cost on
the hot path for non-ADCS collections. All thumbprints are lowercased SHA-1 hex
of the DER certificate — the same value BloodHound/SharpHound emit.
"""
from __future__ import annotations

import hashlib
import logging

logger = logging.getLogger(__name__)


def cert_identity(der: bytes) -> dict | None:
    """Parse a DER certificate into the fields the structural edges need.

    Returns ``{"thumbprint", "ski", "aki", "subject", "issuer", "self_signed"}``
    (ski/aki hex or ``None``), or ``None`` for empty / non-DER input (never
    raises — a malformed cert yields no edge rather than a crash).
    """
    if not der:
        return None
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID

        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return None

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()

    def _ext_hex(oid, attr):
        try:
            val = cert.extensions.get_extension_for_oid(oid).value
            raw = getattr(val, attr)
            return raw.hex() if raw else None
        except Exception:
            return None

    ski = _ext_hex(ExtensionOID.SUBJECT_KEY_IDENTIFIER, "digest")
    aki = _ext_hex(ExtensionOID.AUTHORITY_KEY_IDENTIFIER, "key_identifier")

    return {
        "thumbprint": hashlib.sha1(der).hexdigest().lower(),
        "ski": ski,
        "aki": aki,
        "subject": subject,
        "issuer": issuer,
        "self_signed": subject == issuer,
    }


def link_issuers(identities: list[dict]) -> dict[str, list[str]]:
    """Map each cert's thumbprint to a list of its issuer cert thumbprints.

    Two-pass: index the collected certs by SKI and by Subject-DN, then resolve
    each cert's issuer by AKI.keyIdentifier -> matching SKI, falling back to
    Issuer-DN == a collected Subject-DN. Self-signed certs and certs whose
    issuer is not in the collected set get no entry (empty link).
    """
    by_ski: dict[str, list[str]] = {}
    by_subject: dict[str, list[str]] = {}
    for ident in identities:
        tp = ident.get("thumbprint")
        if not tp:
            continue
        if ident.get("ski"):
            by_ski.setdefault(ident["ski"], []).append(tp)
        if ident.get("subject"):
            by_subject.setdefault(ident["subject"], []).append(tp)

    links: dict[str, list[str]] = {}
    for ident in identities:
        tp = ident.get("thumbprint")
        if not tp or ident.get("self_signed"):
            continue
        issuers: list[str] = []
        aki = ident.get("aki")
        if aki and aki in by_ski:
            issuers = [t for t in by_ski[aki] if t != tp]
        if not issuers:
            issuers = [t for t in by_subject.get(ident.get("issuer", ""), []) if t != tp]
        if issuers:
            links[tp] = issuers
    return links
