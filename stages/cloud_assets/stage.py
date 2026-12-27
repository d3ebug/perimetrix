from __future__ import annotations

from collections import defaultdict

from sqlalchemy import delete, select

from shared.definitions.intel import (
    CLOUD_ASSETS_STAGE,
    MAX_HOSTS_PER_SCAN,
    MAX_LABEL_LENGTH,
    MAX_LIST_ITEMS,
    MAX_NAME_LENGTH,
)
from shared.enums.scan import AssetKind, Phase, StageGroup, StageRole
from shared.enums.target import TargetType
from shared.logging import get_logger
from shared.models.http_asset import HttpAsset
from shared.models.intel import CloudAsset, DnsIntelHost
from shared.models.ip_address import IpAddress
from shared.models.subdomain import Subdomain
from shared.services.intel.cloud import CloudSignals, classify
from shared.services.intel.dns_tier import AddressFacts
from shared.services.intel.names import clean
from shared.utils.datetime import utc_now
from shared.utils.text import counted
from stages.base import Stage, StageResult
from stages.cloud_assets.config import CloudAssetsConfig

logger = get_logger(__name__)


def _cut(value: str | None) -> str | None:
    return value[:MAX_LABEL_LENGTH] if value else None


class CloudAssetsStage(Stage):
    name = CLOUD_ASSETS_STAGE
    title = "Cloud asset discovery"
    description = (
        "Inventory hosts by cloud provider, service and resource type, and show "
        "which sit behind a CDN or WAF."
    )
    phase = Phase.DEPTH.value
    depends_on = frozenset(
        {"dns_intelligence", "http_probe", "cdn_check", "waf_detect"}
    )
    group = StageGroup.ANALYSIS.value
    role = StageRole.CAPABILITY.value
    consumes = frozenset(
        {AssetKind.HOSTS.value, AssetKind.ADDRESSES.value, AssetKind.HTTP_ASSETS.value}
    )
    applies_to = frozenset({TargetType.DOMAIN.value, TargetType.URL.value})
    tools = ()
    touches_target = False
    config_model = CloudAssetsConfig

    def run(self) -> StageResult:
        self._check_abort()
        hosts = self._hosts()
        if not hosts:
            return StageResult(counts={"cloud_assets": 0})
        addresses = self._addresses()
        web = self._web()

        rows: list[CloudAsset] = []
        by_provider: dict[str, int] = defaultdict(int)
        exposed = 0
        now = utc_now()
        for host, (chain, ips) in hosts.items():
            tech, waf, server, sans = web.get(host, ([], None, None, []))
            facts = classify(
                CloudSignals(
                    host=host,
                    cname_chain=chain,
                    addresses=[addresses.get(ip) or AddressFacts(ip) for ip in ips],
                    tech=tech,
                    waf=waf,
                    webserver=server,
                    sans=sans,
                )
            )
            if facts is None:
                continue
            by_provider[facts.provider] += 1
            exposed += facts.origin_exposed
            rows.append(
                CloudAsset(
                    scan_id=self.ctx.scan_id,
                    target_id=self.ctx.target_id,
                    project_id=self.ctx.project_id,
                    host=host[:MAX_NAME_LENGTH],
                    provider=facts.provider[:MAX_LABEL_LENGTH],
                    service=facts.service[:MAX_LABEL_LENGTH],
                    resource_type=facts.resource_type,
                    shielded=facts.shielded,
                    shield=_cut(facts.shield),
                    origin_exposed=facts.origin_exposed,
                    load_balancer=_cut(facts.load_balancer),
                    storage=_cut(facts.storage),
                    ips=ips[:MAX_LIST_ITEMS],
                    evidence=[e[:MAX_NAME_LENGTH] for e in facts.evidence],
                    discovered_at=now,
                )
            )
        self.session.execute(
            delete(CloudAsset).where(CloudAsset.scan_id == self.ctx.scan_id)
        )
        self.session.add_all(rows)
        self.session.commit()
        top = ", ".join(
            f"{name} {count}"
            for name, count in sorted(by_provider.items(), key=lambda i: -i[1])[:3]
        )
        self.emit_progress(
            f"{counted(len(rows), 'cloud asset')}"
            + (f" ({top})" if top else "")
            + f", {exposed} origins without a shield"
        )
        return StageResult(
            counts={
                "cloud_assets": len(rows),
                "cloud_providers": len(by_provider),
                "cloud_origins_exposed": exposed,
            }
        )

    def _hosts(self) -> dict[str, tuple[list[str], list[str]]]:
        """host -> (cname chain, addresses), from DNS intelligence or the subdomain rows."""
        out: dict[str, tuple[list[str], list[str]]] = {}
        for host, chain, a, aaaa in self.session.execute(
            select(
                DnsIntelHost.host,
                DnsIntelHost.cname_chain,
                DnsIntelHost.a,
                DnsIntelHost.aaaa,
            )
            .where(DnsIntelHost.scan_id == self.ctx.scan_id)
            .limit(MAX_HOSTS_PER_SCAN)
        ).all():
            out[clean(host)] = (list(chain or []), [*(a or []), *(aaaa or [])])
        if out:
            return out
        for name, cname, ips in self.session.execute(
            select(Subdomain.name, Subdomain.cname, Subdomain.resolved_ips)
            .where(
                Subdomain.scan_id == self.ctx.scan_id,
                Subdomain.is_excluded.is_(False),
            )
            .limit(MAX_HOSTS_PER_SCAN)
        ).all():
            out[clean(name)] = ([clean(cname)] if cname else [], list(ips or []))
        return out

    def _addresses(self) -> dict[str, AddressFacts]:
        return {
            ip: AddressFacts(ip, asn, org, cdn_name, cdn_type)
            for ip, asn, org, cdn_name, cdn_type in self.session.execute(
                select(
                    IpAddress.ip,
                    IpAddress.asn,
                    IpAddress.asn_org,
                    IpAddress.cdn_name,
                    IpAddress.cdn_type,
                ).where(IpAddress.scan_id == self.ctx.scan_id)
            ).all()
        }

    def _web(self) -> dict[str, tuple[list[str], str | None, str | None, list[str]]]:
        out: dict[str, tuple[list[str], str | None, str | None, list[str]]] = {}
        for host, tech, waf, server, sans in self.session.execute(
            select(
                HttpAsset.host,
                HttpAsset.tech,
                HttpAsset.waf,
                HttpAsset.webserver,
                HttpAsset.tls_sans,
            ).where(HttpAsset.scan_id == self.ctx.scan_id)
        ).all():
            key = clean(host or "")
            if not key:
                continue
            seen = out.get(key)
            merged_tech = sorted(
                {*(seen[0] if seen else []), *[str(t) for t in tech or []]}
            )
            out[key] = (
                merged_tech,
                (seen[1] if seen and seen[1] else waf),
                (seen[2] if seen and seen[2] else server),
                list(sans or []) or (seen[3] if seen else []),
            )
        return out
