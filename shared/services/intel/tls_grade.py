"""A letter grade and the issues behind it for one TLS endpoint."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from shared.definitions.intel import (
    EXPIRY_WARNING_DAYS,
    TLS_ISSUE_BY_KEY,
    WEAK_SIGNATURES,
    TlsGrade,
    TlsIssue,
)

Issue = TlsIssue

_CAP_F = {
    Issue.HANDSHAKE_FAILED,
    Issue.EXPIRED,
    Issue.REVOKED,
    Issue.SSL3_ENABLED,
    Issue.INSECURE_CIPHER,
}
_CAP_C = {
    Issue.SELF_SIGNED,
    Issue.UNTRUSTED,
    Issue.NAME_MISMATCH,
    Issue.TLS10_ENABLED,
    Issue.NOT_YET_VALID,
}
_CAP_B = {
    Issue.TLS11_ENABLED,
    Issue.WEAK_CIPHER,
    Issue.WEAK_SIGNATURE,
    Issue.EXPIRING_SOON,
}

_VERSION_ALIASES = {
    "ssl30": "ssl30",
    "sslv3": "ssl30",
    "ssl 3.0": "ssl30",
    "tls10": "tls10",
    "tls1.0": "tls10",
    "tls 1.0": "tls10",
    "tlsv1": "tls10",
    "tlsv1.0": "tls10",
    "tls11": "tls11",
    "tls1.1": "tls11",
    "tls 1.1": "tls11",
    "tlsv1.1": "tls11",
    "tls12": "tls12",
    "tls1.2": "tls12",
    "tls 1.2": "tls12",
    "tlsv1.2": "tls12",
    "tls13": "tls13",
    "tls1.3": "tls13",
    "tls 1.3": "tls13",
    "tlsv1.3": "tls13",
}


def version_key(value: str | None) -> str | None:
    if not value:
        return None
    return _VERSION_ALIASES.get(value.strip().lower())


@dataclass
class TlsObservation:
    """What one handshake, or the probe that saw it, reports about an endpoint."""

    reached: bool
    negotiated: str | None = None
    versions: list[str] = field(default_factory=list)
    weak_ciphers: list[str] = field(default_factory=list)
    insecure_ciphers: list[str] = field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None
    expired: bool = False
    self_signed: bool = False
    untrusted: bool = False
    mismatched: bool = False
    revoked: bool = False
    wildcard: bool = False
    signature_algorithm: str | None = None
    enumerated: bool = False


@dataclass(frozen=True)
class TlsVerdict:
    grade: str
    issues: list[str]
    days_left: int | None


def _issues(obs: TlsObservation, now: datetime) -> tuple[list[Issue], int | None]:  # noqa: PLR0912
    if not obs.reached:
        return [Issue.HANDSHAKE_FAILED], None
    found: list[Issue] = []
    days_left = None
    if obs.not_after is not None:
        days_left = (obs.not_after - now).days
        if obs.expired or obs.not_after <= now:
            found.append(Issue.EXPIRED)
        elif days_left <= EXPIRY_WARNING_DAYS:
            found.append(Issue.EXPIRING_SOON)
    elif obs.expired:
        found.append(Issue.EXPIRED)
    if obs.not_before is not None and obs.not_before > now:
        found.append(Issue.NOT_YET_VALID)
    if obs.revoked:
        found.append(Issue.REVOKED)
    if obs.self_signed:
        found.append(Issue.SELF_SIGNED)
    elif obs.untrusted:
        found.append(Issue.UNTRUSTED)
    if obs.mismatched:
        found.append(Issue.NAME_MISMATCH)

    versions = {v for v in (version_key(x) for x in obs.versions) if v}
    negotiated = version_key(obs.negotiated)
    if negotiated:
        versions.add(negotiated)
    if "ssl30" in versions:
        found.append(Issue.SSL3_ENABLED)
    if "tls10" in versions:
        found.append(Issue.TLS10_ENABLED)
    if "tls11" in versions:
        found.append(Issue.TLS11_ENABLED)
    # without enumeration only the negotiated version is known
    if (obs.enumerated or negotiated) and "tls13" not in versions:
        found.append(Issue.NO_TLS13)
    if obs.insecure_ciphers:
        found.append(Issue.INSECURE_CIPHER)
    if obs.weak_ciphers:
        found.append(Issue.WEAK_CIPHER)
    algo = (obs.signature_algorithm or "").lower()
    if any(
        algo.startswith(w) or f"-{w}" in algo or f"with{w}" in algo
        for w in WEAK_SIGNATURES
    ):
        found.append(Issue.WEAK_SIGNATURE)
    if obs.wildcard:
        found.append(Issue.WILDCARD)
    return found, days_left


def grade(obs: TlsObservation, now: datetime) -> TlsVerdict:
    """F for anything that breaks trust outright, A+ for TLS 1.3 with nothing wrong."""
    found, days_left = _issues(obs, now)
    keys = set(found)
    if keys & _CAP_F:
        letter = TlsGrade.F
    elif keys & _CAP_C:
        letter = TlsGrade.C
    elif keys & _CAP_B:
        letter = TlsGrade.B
    elif Issue.NO_TLS13 in keys:
        letter = TlsGrade.A
    else:
        letter = (
            TlsGrade.A_PLUS
            if obs.enumerated or version_key(obs.negotiated) == "tls13"
            else TlsGrade.A
        )
    # a server that offers TLS 1.0 and SSL-era suites is no better than D
    if (
        letter == TlsGrade.C
        and Issue.TLS10_ENABLED in keys
        and Issue.WEAK_CIPHER in keys
    ):
        letter = TlsGrade.D
    order = {str(spec.key): i for i, spec in enumerate(TLS_ISSUE_BY_KEY.values())}
    issues = sorted({str(k) for k in found}, key=lambda k: order.get(k, 99))
    return TlsVerdict(grade=letter.value, issues=issues, days_left=days_left)
