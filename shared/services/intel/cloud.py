"""Name a host's cloud provider, service and shielding from what the scan saw."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from shared.definitions.intel import (
    CDN_ASNS,
    CLOUD_ASNS,
    CLOUD_PATTERNS,
    CloudPattern,
    ResourceType,
)
from shared.services.intel.dns_tier import (
    AddressFacts,
    provider_from_cdncheck,
    provider_from_org,
)

# technology names that show an edge network sits in front
_EDGE_TECH: tuple[tuple[str, str], ...] = (
    ("cloudflare", "Cloudflare"),
    ("amazon cloudfront", "AWS"),
    ("cloudfront", "AWS"),
    ("akamai", "Akamai"),
    ("fastly", "Fastly"),
    ("azure front door", "Azure"),
    ("azure cdn", "Azure"),
    ("imperva", "Imperva"),
    ("incapsula", "Imperva"),
    ("sucuri", "Sucuri"),
    ("bunnycdn", "Bunny"),
)


@dataclass
class CloudSignals:
    host: str
    cname_chain: Sequence[str] = ()
    addresses: Sequence[AddressFacts] = ()
    tech: Sequence[str] = ()
    waf: str | None = None
    webserver: str | None = None
    sans: Sequence[str] = ()


@dataclass
class CloudAssetFacts:
    host: str
    provider: str
    service: str
    resource_type: str
    shielded: bool
    shield: str | None
    origin_exposed: bool
    load_balancer: str | None = None
    storage: str | None = None
    evidence: list[str] = field(default_factory=list)


def _pattern_for(names: Sequence[str]) -> tuple[CloudPattern, str] | None:
    for name in names:
        low = name.lower()
        for pattern in CLOUD_PATTERNS:
            if pattern.fragment in low:
                return pattern, name
    return None


def _shield(signals: CloudSignals) -> tuple[str | None, str | None]:
    """(shield, evidence): the edge or WAF a request passes before the origin."""
    if signals.waf:
        return signals.waf.strip()[:100], f"waf {signals.waf}"
    for facts in signals.addresses:
        if facts.cdn_type in ("cdn", "waf"):
            name = provider_from_cdncheck(facts.cdn_name) or "CDN"
            return (
                name,
                f"{facts.ip} is {facts.cdn_type} {facts.cdn_name or ''}".strip(),
            )
        if facts.asn in CDN_ASNS:
            return CDN_ASNS[facts.asn], f"{facts.ip} in AS{facts.asn}"
    blob = " ".join([*signals.tech, signals.webserver or ""]).lower()
    for needle, provider in _EDGE_TECH:
        if needle in blob:
            return provider, f"technology {needle}"
    return None, None


def classify(signals: CloudSignals) -> CloudAssetFacts | None:
    """None for a host with no sign of any cloud or edge provider."""
    evidence: list[str] = []
    provider = service = resource = None
    shields_itself = False
    hit = _pattern_for([signals.host, *signals.cname_chain])
    if hit:
        pattern, name = hit
        provider, service, resource = (
            pattern.provider,
            pattern.service,
            pattern.resource,
        )
        shields_itself = pattern.shields
        evidence.append(f"name {name}")
    if provider is None:
        san_hit = _pattern_for(list(signals.sans))
        if san_hit:
            pattern, name = san_hit
            provider, service, resource = (
                pattern.provider,
                pattern.service,
                pattern.resource,
            )
            shields_itself = pattern.shields
            evidence.append(f"certificate names {name}")
    if provider is None:
        for facts in signals.addresses:
            if facts.asn in CLOUD_ASNS:
                provider = CLOUD_ASNS[facts.asn]
                evidence.append(f"{facts.ip} in AS{facts.asn}")
                break
            if facts.cdn_type == "cloud":
                provider = provider_from_cdncheck(facts.cdn_name)
                evidence.append(f"{facts.ip} is cloud {facts.cdn_name or ''}".strip())
                break
        if provider is None:
            for facts in signals.addresses:
                guess = provider_from_org(facts.asn_org)
                if guess:
                    provider = guess
                    evidence.append(f"{facts.ip} announced by {facts.asn_org}")
                    break
        if provider:
            service = f"{provider} compute"
            resource = ResourceType.COMPUTE.value

    shield, shield_evidence = _shield(signals)
    if provider is None and shield:
        provider, service, resource = shield, f"{shield} edge", ResourceType.CDN.value
        shields_itself = True
    if provider is None:
        return None
    if shield_evidence:
        evidence.append(shield_evidence)
    if shields_itself and not shield:
        shield = provider
    shielded = shield is not None
    # a name that does not resolve is a takeover question, not an open origin
    origin_exposed = (
        bool(signals.addresses)
        and not shielded
        and resource
        in (
            ResourceType.COMPUTE.value,
            ResourceType.PAAS.value,
            ResourceType.LOAD_BALANCER.value,
            ResourceType.SERVERLESS.value,
            ResourceType.API_GATEWAY.value,
        )
    )
    return CloudAssetFacts(
        host=signals.host,
        provider=provider,
        service=service or provider,
        resource_type=resource or ResourceType.OTHER.value,
        shielded=shielded,
        shield=shield,
        origin_exposed=origin_exposed,
        load_balancer=service if resource == ResourceType.LOAD_BALANCER.value else None,
        storage=service if resource == ResourceType.OBJECT_STORAGE.value else None,
        evidence=evidence[:6],
    )
