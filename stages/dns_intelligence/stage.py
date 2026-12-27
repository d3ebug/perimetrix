from __future__ import annotations

from collections import defaultdict

from sqlalchemy import delete, select

from shared.definitions.domains import registrable_domain
from shared.definitions.intel import (
    DNS_INTEL_STAGE,
    MAX_CNAME_DEPTH,
    MAX_HOSTS_PER_SCAN,
    MAX_LABEL_LENGTH,
    MAX_LIST_ITEMS,
    MAX_NAME_LENGTH,
    HostTier,
)
from shared.definitions.intensity import TransportTool
from shared.enums.scan import AssetKind, Intensity, Phase, StageGroup, StageRole
from shared.enums.target import TargetType
from shared.logging import get_logger
from shared.models.intel import DnsIntelHost
from shared.models.ip_address import IpAddress
from shared.models.subdomain import Subdomain
from shared.services.intel.dns_tier import AddressFacts, classify
from shared.services.intel.names import clean
from shared.utils.datetime import utc_now
from shared.utils.text import counted
from stages.base import Stage, StageResult
from stages.dns_intelligence.config import DnsIntelligenceConfig
from tools.dnsx.client import DnsxClient, DnsxError

logger = get_logger(__name__)

_RUN_TIMEOUT = 900
_BATCH = 2000
_MAX_PTR = 2000
_MIN_THREADS = 10


def _strings(values) -> list[str]:
    if not isinstance(values, list):
        return []
    return [clean(str(v)) for v in values if v]


class DnsIntelligenceStage(Stage):
    name = DNS_INTEL_STAGE
    title = "DNS intelligence"
    description = (
        "Resolve every name in full, follow CNAME chains, read reverse names and "
        "sort each name into CDN, cloud or direct hosting."
    )
    phase = Phase.DEPTH.value
    depends_on = frozenset({"subdomain_discovery", "cdn_check", "vhost"})
    group = StageGroup.HOSTS.value
    role = StageRole.SUPPORT.value
    consumes = frozenset({AssetKind.HOSTS.value, AssetKind.ADDRESSES.value})
    applies_to = frozenset({TargetType.DOMAIN.value, TargetType.URL.value})
    tools = ("dnsx",)
    transport_tool = TransportTool.DNSX.value
    touches_target = True
    passive_capable = True
    config_model = DnsIntelligenceConfig

    def run(self) -> StageResult:
        self._check_abort()
        names, over = self._names()
        if not names:
            return StageResult(counts={"dns_hosts": 0})
        try:
            client = DnsxClient(
                timeout=_RUN_TIMEOUT,
                threads=max(self.transport.threads, _MIN_THREADS),
                query_timeout=self.transport.timeout,
                recorder=self.ctx.recorder,
                extra_args=self.ctx.resolved.tool_args("dnsx"),
            )
        except DnsxError as exc:
            return StageResult(warnings=[str(exc)], partial=True)

        answers = self._resolve(client, names)
        self._check_abort()
        facts = self._addresses()
        ptr = self._ptr(client, answers)

        rows: list[DnsIntelHost] = []
        dangling = 0
        tiers: dict[str, int] = defaultdict(int)
        now = utc_now()
        for name in names:
            found = answers.get(name, {})
            a = found.get("a", [])
            aaaa = found.get("aaaa", [])
            chain = found.get("cname", [])[:MAX_CNAME_DEPTH]
            addresses = [facts.get(ip) or AddressFacts(ip) for ip in [*a, *aaaa]]
            tier = classify(addresses, chain)
            is_dangling = bool(chain) and not a and not aaaa
            if is_dangling:
                dangling += 1
                tier_value = HostTier.UNRESOLVED.value
            else:
                tier_value = tier.tier
            tiers[tier_value] += 1
            first = next((f for f in addresses if f.asn), None)
            rows.append(
                DnsIntelHost(
                    scan_id=self.ctx.scan_id,
                    target_id=self.ctx.target_id,
                    project_id=self.ctx.project_id,
                    host=name[:MAX_NAME_LENGTH],
                    zone=registrable_domain(name) or None,
                    a=a[:MAX_LIST_ITEMS],
                    aaaa=aaaa[:MAX_LIST_ITEMS],
                    cname_chain=[c[:MAX_NAME_LENGTH] for c in chain],
                    ptr=sorted({p for ip in a[:5] for p in ptr.get(ip, [])})[
                        :MAX_LIST_ITEMS
                    ],
                    tier=tier_value,
                    tier_reason=tier.reason,
                    provider=(tier.provider or None)
                    and tier.provider[:MAX_LABEL_LENGTH],
                    asn=first.asn if first else None,
                    asn_org=(first.asn_org or None) if first else None,
                    dangling=is_dangling,
                    dangling_target=chain[-1][:MAX_NAME_LENGTH]
                    if is_dangling
                    else None,
                    discovered_at=now,
                )
            )
        self.session.execute(
            delete(DnsIntelHost).where(DnsIntelHost.scan_id == self.ctx.scan_id)
        )
        self.session.add_all(rows)
        self.session.commit()

        self.emit_progress(
            f"{counted(len(rows), 'name')} mapped, "
            f"{tiers[HostTier.CDN.value]} behind a CDN, "
            f"{tiers[HostTier.CLOUD.value]} on cloud, {dangling} dangling"
        )
        warnings = (
            [f"{counted(over, 'name')} over the {MAX_HOSTS_PER_SCAN:,} cap not mapped."]
            if over
            else []
        )
        return StageResult(
            counts={
                "dns_hosts": len(rows),
                "dns_cdn": tiers[HostTier.CDN.value],
                "dns_cloud": tiers[HostTier.CLOUD.value],
                "dns_direct": tiers[HostTier.DIRECT.value],
                "dns_dangling": dangling,
            },
            warnings=warnings,
            partial=bool(over),
        )

    def _names(self) -> tuple[list[str], int]:
        rows = self.session.execute(
            select(Subdomain.name).where(
                Subdomain.scan_id == self.ctx.scan_id,
                Subdomain.is_excluded.is_(False),
            )
        ).scalars()
        names = sorted({clean(str(n)) for n in rows if n})
        kept = names[:MAX_HOSTS_PER_SCAN]
        return kept, len(names) - len(kept)

    def _resolve(
        self, client: DnsxClient, names: list[str]
    ) -> dict[str, dict[str, list[str]]]:
        out: dict[str, dict[str, list[str]]] = {}
        for start in range(0, len(names), _BATCH):
            self._check_abort()
            batch = names[start : start + _BATCH]
            self.emit_progress(f"resolving names {start + 1} to {start + len(batch)}")
            result = client.query(batch, record_types=["a", "aaaa", "cname"])
            for rec in result.json_records:
                host = clean(str(rec.get("host") or ""))
                if not host:
                    continue
                found = out.setdefault(host, {"a": [], "aaaa": [], "cname": []})
                for kind in ("a", "aaaa", "cname"):
                    for value in _strings(rec.get(kind)):
                        if value not in found[kind]:
                            found[kind].append(value)
        return out

    def _addresses(self) -> dict[str, AddressFacts]:
        rows = self.session.execute(
            select(
                IpAddress.ip,
                IpAddress.asn,
                IpAddress.asn_org,
                IpAddress.cdn_name,
                IpAddress.cdn_type,
            ).where(IpAddress.scan_id == self.ctx.scan_id)
        ).all()
        return {
            ip: AddressFacts(ip, asn, org, cdn_name, cdn_type)
            for ip, asn, org, cdn_name, cdn_type in rows
        }

    def _ptr(
        self,
        client: DnsxClient,
        answers: dict[str, dict[str, list[str]]],
    ) -> dict[str, list[str]]:
        known: dict[str, list[str]] = {}
        for ip, names in self.session.execute(
            select(IpAddress.ip, IpAddress.ptr_hostnames).where(
                IpAddress.scan_id == self.ctx.scan_id
            )
        ).all():
            if names:
                known[ip] = _strings(names)
        cfg: DnsIntelligenceConfig = self.cfg
        if not cfg.reverse_lookups:
            return known
        if self.ctx.resolved.intensity == Intensity.PASSIVE.value:
            return known
        wanted = sorted(
            {ip for found in answers.values() for ip in found.get("a", [])[:5]}
            - set(known)
        )[:_MAX_PTR]
        if not wanted:
            return known
        try:
            result = client.ptr(wanted)
        except DnsxError:
            return known
        for rec in result.json_records:
            ip = str(rec.get("host") or "").strip()
            names = _strings(rec.get("ptr"))
            if ip and names:
                known[ip] = names
        return known
