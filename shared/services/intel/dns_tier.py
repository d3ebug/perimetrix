"""Which tier a name lands on: an edge network, cloud compute or its own network."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from shared.definitions.intel import (
    ASN_ORG_HINTS,
    CDN_ASNS,
    CDNCHECK_NAMES,
    CLOUD_ASNS,
    CLOUD_PATTERNS,
    HostTier,
    ResourceType,
    TierReason,
)


@dataclass(frozen=True)
class AddressFacts:
    ip: str
    asn: int | None = None
    asn_org: str | None = None
    cdn_name: str | None = None
    cdn_type: str | None = None


@dataclass(frozen=True)
class Tiering:
    tier: str
    reason: str
    provider: str | None = None


def provider_from_cdncheck(name: str | None) -> str | None:
    if not name:
        return None
    low = name.lower()
    for key, provider in CDNCHECK_NAMES.items():
        if key in low:
            return provider
    return name.strip()[:100] or None


def provider_from_org(org: str | None) -> str | None:
    if not org:
        return None
    low = org.lower()
    for hint, provider in ASN_ORG_HINTS:
        if hint in low:
            return provider
    return None


def edge_in_chain(chain: Iterable[str]) -> str | None:
    """The edge provider a CNAME chain points into, if any."""
    for name in chain:
        low = name.lower()
        for pattern in CLOUD_PATTERNS:
            if pattern.resource == ResourceType.CDN.value and pattern.fragment in low:
                return pattern.provider
    return None


def classify(addresses: Sequence[AddressFacts], cname_chain: Sequence[str]) -> Tiering:  # noqa: PLR0911
    """An edge named by the CNAME chain or by cdncheck wins, then cloud, then CDN ASNs.

    Edge networks run inside cloud ASNs (CloudFront sits in AS16509), so the
    stronger, more specific evidence is read first.
    """
    if not addresses and not cname_chain:
        return Tiering(HostTier.UNRESOLVED.value, TierReason.NONE.value)
    edge = edge_in_chain(cname_chain)
    if edge:
        return Tiering(HostTier.CDN.value, TierReason.CNAME.value, edge)
    for facts in addresses:
        if facts.cdn_type in ("cdn", "waf"):
            return Tiering(
                HostTier.CDN.value,
                TierReason.CDNCHECK.value,
                provider_from_cdncheck(facts.cdn_name),
            )
    for facts in addresses:
        if facts.asn is not None and facts.asn in CLOUD_ASNS:
            return Tiering(
                HostTier.CLOUD.value, TierReason.ASN.value, CLOUD_ASNS[facts.asn]
            )
        if facts.cdn_type == "cloud":
            return Tiering(
                HostTier.CLOUD.value,
                TierReason.CDNCHECK.value,
                provider_from_cdncheck(facts.cdn_name),
            )
    for facts in addresses:
        if facts.asn is not None and facts.asn in CDN_ASNS:
            return Tiering(
                HostTier.CDN.value, TierReason.ASN.value, CDN_ASNS[facts.asn]
            )
    if not addresses:
        return Tiering(HostTier.UNRESOLVED.value, TierReason.NONE.value)
    org = next((provider_from_org(a.asn_org) for a in addresses if a.asn_org), None)
    reason = TierReason.ASN.value if org else TierReason.NONE.value
    return Tiering(HostTier.DIRECT.value, reason, org)
