"""Match the domains a target leans on against known vendors."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from shared.definitions.domains import registrable_domain
from shared.definitions.intel import (
    MAX_SEEN_ON,
    VENDORS,
    VERIFICATION_RISK,
    VERIFICATION_TXT,
    Vendor,
    VendorRisk,
    VendorSource,
)
from shared.services.intel.names import clean, is_ip


def match(domain: str) -> Vendor | None:
    """A dotted fragment matches the name or a parent; a bare word matches anywhere."""
    name = clean(domain)
    if not name or is_ip(name):
        return None
    for vendor in VENDORS:
        frag = vendor.fragment
        if "." in frag:
            if (
                name == frag
                or name.endswith("." + frag)
                or (frag.startswith(("_", "l.")) and frag in name)
            ):
                return vendor
        elif frag in name:
            return vendor
    return None


def verification(txt: str) -> tuple[str, str, str] | None:
    """(service, category, risk) for a domain-verification TXT record."""
    low = txt.strip().strip('"').lower()
    for prefix, service, category in VERIFICATION_TXT:
        if low.startswith(prefix):
            return (
                service,
                category,
                VERIFICATION_RISK.get(category, VendorRisk.LOW.value),
            )
    return None


@dataclass
class VendorHit:
    key: str
    service: str
    category: str
    risk: str
    domains: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    seen_on: set[str] = field(default_factory=set)
    url: str | None = None
    status_code: int | None = None
    tenant: bool = False


class VendorLedger:
    """One row per vendor service, however many domains and sources point at it."""

    def __init__(self, own_zones: Iterable[str]) -> None:
        self._own = {clean(z) for z in own_zones if z}
        self.hits: dict[str, VendorHit] = {}

    def _owned(self, domain: str) -> bool:
        zone = registrable_domain(domain)
        return bool(zone) and zone in self._own

    def add_domain(self, domain: str, source: str, seen_on: str | None) -> bool:
        name = clean(domain)
        if not name or self._owned(name):
            return False
        vendor = match(name)
        if vendor is None:
            return False
        hit = self.hits.setdefault(
            vendor.name,
            VendorHit(vendor.name, vendor.name, vendor.category, vendor.risk),
        )
        hit.domains.add(name)
        hit.sources.add(source)
        if seen_on and len(hit.seen_on) < MAX_SEEN_ON:
            hit.seen_on.add(clean(seen_on))
        return True

    def add_verification(self, txt: str, zone: str) -> bool:
        found = verification(txt)
        if found is None:
            return False
        service, category, risk = found
        hit = self.hits.setdefault(service, VendorHit(service, service, category, risk))
        hit.sources.add(VendorSource.TXT.value)
        if len(hit.seen_on) < MAX_SEEN_ON:
            hit.seen_on.add(clean(zone))
        return True

    def add_tenant(
        self, service: str, category: str, url: str, status_code: int, zone: str
    ) -> None:
        key = f"tenant:{service}"
        risk = VERIFICATION_RISK.get(category, VendorRisk.MEDIUM.value)
        hit = self.hits.setdefault(
            key, VendorHit(key, service, category, risk, tenant=True)
        )
        hit.sources.add(VendorSource.TENANT.value)
        hit.url = url
        hit.status_code = status_code
        hit.seen_on.add(clean(zone))
