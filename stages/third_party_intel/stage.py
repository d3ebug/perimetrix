from __future__ import annotations

import re
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor

import httpx
from sqlalchemy import delete, select

from shared.definitions.constants import SCAN_USER_AGENT
from shared.definitions.domains import registrable_domain
from shared.definitions.intel import (
    MAX_LABEL_LENGTH,
    MAX_LIST_ITEMS,
    MAX_NAME_LENGTH,
    MAX_SEEN_ON,
    MAX_VENDORS_PER_SCAN,
    SAAS_TENANTS,
    TENANT_ABSENT_CODES,
    TENANT_PROBE_TIMEOUT,
    THIRD_PARTY_STAGE,
    VendorRisk,
    VendorSource,
)
from shared.definitions.intensity import TransportTool
from shared.enums.scan import AssetKind, Intensity, Phase, StageGroup, StageRole
from shared.enums.target import TargetType
from shared.logging import get_logger
from shared.models.endpoint import Endpoint
from shared.models.http_asset import HttpAsset
from shared.models.intel import DnsIntelHost, ThirdPartyVendor
from shared.models.subdomain import Subdomain
from shared.services.domain_posture import spf as spf_rules
from shared.services.domain_posture.records import mx_host
from shared.services.intel.names import clean, hosts_in, url_host
from shared.services.intel.vendors import VendorLedger
from shared.utils.datetime import utc_now
from shared.utils.text import counted
from shared.utils.validation import normalize_domain
from stages.base import Stage, StageResult
from stages.third_party_intel.config import ThirdPartyIntelConfig
from tools.dnsx.client import DnsxClient, DnsxError

logger = get_logger(__name__)

_READ_CAP = 20_000
_BODY_CAP = 300_000
_HEADER_SOURCES = (
    "content-security-policy",
    "content-security-policy-report-only",
    "link",
    "report-to",
    "nel",
    "set-cookie",
    "via",
    "server",
    "x-powered-by",
    "access-control-allow-origin",
)
_ASSET_RE = re.compile(
    r"""<(?:script|link|iframe|img|source|embed|form)\b[^>]*?\b(?:src|href|action)\s*=\s*["']?(?P<u>(?:https?:)?//[^"'\s>]+)""",
    re.IGNORECASE,
)
_RISK_ORDER = {
    VendorRisk.HIGH.value: 0,
    VendorRisk.MEDIUM.value: 1,
    VendorRisk.LOW.value: 2,
}
_TENANT_WORKERS = 8


class ThirdPartyIntelStage(Stage):
    name = THIRD_PARTY_STAGE
    title = "Third-party intelligence"
    description = (
        "Find the SaaS, analytics, payment, mail and hosting vendors a target "
        "depends on, and the tenants it holds with them."
    )
    phase = Phase.DEPTH.value
    depends_on = frozenset({"http_probe", "dns_intelligence", "url_discovery"})
    group = StageGroup.ANALYSIS.value
    role = StageRole.CAPABILITY.value
    consumes = frozenset(
        {AssetKind.HOSTS.value, AssetKind.HTTP_ASSETS.value, AssetKind.ENDPOINTS.value}
    )
    applies_to = frozenset({TargetType.DOMAIN.value, TargetType.URL.value})
    tools = ("dnsx",)
    transport_tool = TransportTool.HTTPX.value
    touches_target = True
    passive_capable = True
    config_model = ThirdPartyIntelConfig

    def run(self) -> StageResult:
        self._check_abort()
        apex = normalize_domain(self.ctx.target_value)
        zones = self._zones(apex)
        ledger = VendorLedger(zones)

        self._from_web(ledger)
        self._from_endpoints(ledger)
        self._from_cnames(ledger)
        self._check_abort()
        self._from_dns(ledger, zones)

        cfg: ThirdPartyIntelConfig = self.cfg
        passive = self.ctx.resolved.intensity == Intensity.PASSIVE.value
        tenants = 0
        if cfg.tenant_probes and not passive:
            tenants = self._tenants(ledger, apex)

        hits = sorted(
            ledger.hits.values(),
            key=lambda h: (_RISK_ORDER.get(h.risk, 9), h.category, h.service),
        )[:MAX_VENDORS_PER_SCAN]
        now = utc_now()
        rows = [
            ThirdPartyVendor(
                scan_id=self.ctx.scan_id,
                target_id=self.ctx.target_id,
                project_id=self.ctx.project_id,
                service=hit.service[:MAX_LABEL_LENGTH],
                category=hit.category,
                risk=hit.risk,
                tenant=hit.tenant,
                domains=sorted(d[:MAX_NAME_LENGTH] for d in hit.domains)[
                    :MAX_LIST_ITEMS
                ],
                sources=sorted(hit.sources),
                seen_on=sorted(s[:MAX_NAME_LENGTH] for s in hit.seen_on)[:MAX_SEEN_ON],
                url=hit.url[:MAX_NAME_LENGTH] if hit.url else None,
                status_code=hit.status_code,
                discovered_at=now,
            )
            for hit in hits
        ]
        self.session.execute(
            delete(ThirdPartyVendor).where(ThirdPartyVendor.scan_id == self.ctx.scan_id)
        )
        self.session.add_all(rows)
        self.session.commit()
        high = sum(1 for r in rows if r.risk == VendorRisk.HIGH.value)
        self.emit_progress(
            f"{counted(len(rows), 'vendor')}, {high} holding sensitive access, "
            f"{counted(tenants, 'tenant')} found"
        )
        return StageResult(
            counts={
                "third_party_vendors": len(rows),
                "third_party_high_risk": high,
                "saas_tenants": tenants,
            }
        )

    # ---------------------------------------------------------- sources

    def _zones(self, apex: str) -> set[str]:
        zones = {registrable_domain(apex)} if apex else set()
        for name in self.session.execute(
            select(Subdomain.name)
            .where(Subdomain.scan_id == self.ctx.scan_id)
            .limit(_READ_CAP)
        ).scalars():
            zone = registrable_domain(str(name or ""))
            if zone:
                zones.add(zone)
        zones.discard("")
        return zones

    def _from_web(self, ledger: VendorLedger) -> None:
        rows = self.session.execute(
            select(HttpAsset.host, HttpAsset.response_headers, HttpAsset.response_body)
            .where(HttpAsset.scan_id == self.ctx.scan_id)
            .limit(_READ_CAP)
        ).all()
        for host, headers, body in rows:
            for key, value in (headers or {}).items():
                low = str(key).lower()
                if low not in _HEADER_SOURCES:
                    continue
                source = (
                    VendorSource.CSP.value
                    if low.startswith("content-security-policy")
                    else VendorSource.HEADER.value
                )
                values = value if isinstance(value, list) else [value]
                for item in values:
                    for name in hosts_in(str(item)):
                        ledger.add_domain(name, source, host)
            if body:
                for match in _ASSET_RE.finditer(str(body)[:_BODY_CAP]):
                    raw = match.group("u")
                    found = url_host(raw if raw.startswith("http") else f"https:{raw}")
                    if found:
                        ledger.add_domain(found, VendorSource.SCRIPT.value, host)

    def _from_endpoints(self, ledger: VendorLedger) -> None:
        for host, found_on in self.session.execute(
            select(Endpoint.host, Endpoint.found_on)
            .where(Endpoint.scan_id == self.ctx.scan_id)
            .limit(_READ_CAP)
        ).all():
            page = url_host(found_on) if found_on else None
            ledger.add_domain(str(host or ""), VendorSource.LINK.value, page)

    def _from_cnames(self, ledger: VendorLedger) -> None:
        rows: Iterable = self.session.execute(
            select(DnsIntelHost.host, DnsIntelHost.cname_chain).where(
                DnsIntelHost.scan_id == self.ctx.scan_id
            )
        ).all()
        if not rows:
            rows = self.session.execute(
                select(Subdomain.name, Subdomain.cname).where(
                    Subdomain.scan_id == self.ctx.scan_id,
                    Subdomain.cname.isnot(None),
                )
            ).all()
            rows = [(name, [cname]) for name, cname in rows]
        for host, chain in rows:
            for name in chain or []:
                ledger.add_domain(str(name), VendorSource.CNAME.value, host)

    def _from_dns(self, ledger: VendorLedger, zones: set[str]) -> None:
        """MX exchanges, SPF includes and verification records of each zone."""
        if not zones:
            return
        try:
            client = DnsxClient(
                timeout=120,
                recorder=self.ctx.recorder,
                extra_args=self.ctx.resolved.tool_args("dnsx"),
            )
            result = client.query(sorted(zones)[:200], record_types=["txt", "mx"])
        except DnsxError as exc:
            logger.info("zone record lookups skipped", error=str(exc))
            return
        for rec in result.json_records:
            zone = clean(str(rec.get("host") or ""))
            for exchange in rec.get("mx") or []:
                ledger.add_domain(mx_host(str(exchange)), VendorSource.MX.value, zone)
            txt = [str(v) for v in rec.get("txt") or []]
            for record in spf_rules.spf_records(txt)[:1]:
                for include in spf_rules.referenced_zones(record):
                    ledger.add_domain(include, VendorSource.SPF.value, zone)
            for value in txt:
                ledger.add_verification(value, zone)

    def _tenants(self, ledger: VendorLedger, apex: str) -> int:
        zone = registrable_domain(apex)
        slug = zone.split(".", 1)[0] if zone else ""
        if not slug or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", slug):
            return 0
        probes = [
            (tpl.format(slug=slug), service, cat) for tpl, service, cat in SAAS_TENANTS
        ]
        proxy = self.net_options().proxy_url or None

        def one(probe: tuple[str, str, str]) -> tuple[tuple[str, str, str], int]:
            url = probe[0]
            try:
                with httpx.Client(
                    timeout=TENANT_PROBE_TIMEOUT,
                    follow_redirects=False,
                    proxy=proxy,
                    headers={"User-Agent": SCAN_USER_AGENT},
                ) as client:
                    return probe, client.get(url).status_code
            except (httpx.HTTPError, ValueError):
                return probe, 0

        self.emit_progress(f"asking {len(probes)} SaaS products for a {slug} tenant")
        found = 0
        with ThreadPoolExecutor(max_workers=_TENANT_WORKERS) as pool:
            for (url, service, category), code in pool.map(one, probes):
                if code in TENANT_ABSENT_CODES:
                    continue
                ledger.add_tenant(service, category, url, code, zone)
                found += 1
        return found
