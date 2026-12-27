"""DNS intelligence, TLS, cloud assets and third parties over one scope of scans."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from shared.definitions.intel import (
    CATEGORY_LABELS,
    GRADE_ORDER,
    RESOURCE_LABELS,
    SOURCE_LABELS,
    TIER_LABELS,
    TLS_ISSUE_BY_KEY,
    HostTier,
    TlsIssue,
    VendorRisk,
)
from shared.models.intel import (
    CloudAsset,
    CloudAssetRead,
    CloudSummary,
    Count,
    DnsIntelHost,
    DnsIntelHostRead,
    DnsIntelSummary,
    IntelOverview,
    ThirdPartySummary,
    ThirdPartyVendor,
    ThirdPartyVendorRead,
    TlsEndpoint,
    TlsEndpointRead,
    TlsSummary,
)
from shared.services.asset_query import QueryScope, ScopeLike

MAX_ROWS = 2000
_DEPRECATED = {
    TlsIssue.SSL3_ENABLED.value,
    TlsIssue.TLS10_ENABLED.value,
    TlsIssue.TLS11_ENABLED.value,
}
_RISK_RANK = {
    VendorRisk.HIGH.value: 0,
    VendorRisk.MEDIUM.value: 1,
    VendorRisk.LOW.value: 2,
}
_GRADE_RANK = {g: i for i, g in enumerate(reversed(GRADE_ORDER))}


def _counts(
    values: Iterable[str], labels: dict[str, str] | Callable[[str], str] | None = None
) -> list[Count]:
    tally = Counter(v for v in values if v)

    def label(key: str) -> str:
        if labels is None:
            return key
        if callable(labels):
            return labels(key)
        return labels.get(key, key)

    return [
        Count(key=k, label=label(k), count=n)
        for k, n in sorted(tally.items(), key=lambda i: (-i[1], i[0]))
    ]


class IntelService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def _rows(self, model, project_id: UUID, scope: ScopeLike) -> list:
        scope = QueryScope.of(scope)
        if not scope:
            return []
        return list(
            (
                await self.session.execute(
                    select(model).where(
                        model.project_id == project_id, scope.match(model.scan_id)
                    )
                )
            )
            .scalars()
            .all()
        )

    async def dns(self, project_id: UUID, scope: ScopeLike) -> DnsIntelSummary:
        rows: list[DnsIntelHost] = await self._rows(DnsIntelHost, project_id, scope)
        ordered = sorted(
            rows,
            key=lambda r: (not r.dangling, r.tier != HostTier.DIRECT.value, r.host),
        )
        return DnsIntelSummary(
            covered=bool(rows),
            hosts=len(rows),
            resolving=sum(1 for r in rows if r.a or r.aaaa),
            dangling=sum(1 for r in rows if r.dangling),
            tiers=_counts((r.tier for r in rows), TIER_LABELS),
            providers=_counts(r.provider for r in rows if r.provider)[:20],
            rows=[
                DnsIntelHostRead.model_validate(r, from_attributes=True)
                for r in ordered[:MAX_ROWS]
            ],
        )

    async def tls(self, project_id: UUID, scope: ScopeLike) -> TlsSummary:
        rows: list[TlsEndpoint] = await self._rows(TlsEndpoint, project_id, scope)
        ordered = sorted(
            rows,
            key=lambda r: (
                _GRADE_RANK.get(r.grade, 0),
                r.days_left if r.days_left is not None else 10**6,
                r.host,
            ),
        )

        def issue_label(key: str) -> str:
            spec = TLS_ISSUE_BY_KEY.get(key)
            return spec.label if spec else key

        return TlsSummary(
            covered=bool(rows),
            endpoints=len(rows),
            expiring=sum(
                1 for r in rows if TlsIssue.EXPIRING_SOON.value in (r.issues or [])
            ),
            expired=sum(1 for r in rows if TlsIssue.EXPIRED.value in (r.issues or [])),
            deprecated=sum(1 for r in rows if set(r.issues or []) & _DEPRECATED),
            grades=sorted(
                _counts(r.grade for r in rows),
                key=lambda c: GRADE_ORDER.index(c.key) if c.key in GRADE_ORDER else 99,
            ),
            issues=_counts((i for r in rows for i in (r.issues or [])), issue_label),
            issuers=_counts(r.issuer for r in rows if r.issuer)[:12],
            rows=[
                TlsEndpointRead.model_validate(r, from_attributes=True)
                for r in ordered[:MAX_ROWS]
            ],
        )

    async def cloud(self, project_id: UUID, scope: ScopeLike) -> CloudSummary:
        rows: list[CloudAsset] = await self._rows(CloudAsset, project_id, scope)
        ordered = sorted(rows, key=lambda r: (not r.origin_exposed, r.provider, r.host))
        return CloudSummary(
            covered=bool(rows),
            assets=len(rows),
            shielded=sum(1 for r in rows if r.shielded),
            origin_exposed=sum(1 for r in rows if r.origin_exposed),
            storage=sum(1 for r in rows if r.storage),
            providers=_counts(r.provider for r in rows),
            resources=_counts((r.resource_type for r in rows), RESOURCE_LABELS),
            rows=[
                CloudAssetRead.model_validate(r, from_attributes=True)
                for r in ordered[:MAX_ROWS]
            ],
        )

    async def third_party(
        self, project_id: UUID, scope: ScopeLike
    ) -> ThirdPartySummary:
        rows: list[ThirdPartyVendor] = await self._rows(
            ThirdPartyVendor, project_id, scope
        )
        merged: dict[tuple[str, bool], ThirdPartyVendor] = {}
        for row in rows:
            key = (row.service, row.tenant)
            held = merged.get(key)
            if held is None:
                merged[key] = row
                continue
            held.domains = sorted({*held.domains, *row.domains})
            held.sources = sorted({*held.sources, *row.sources})
            held.seen_on = sorted({*held.seen_on, *row.seen_on})
        vendors = sorted(
            merged.values(),
            key=lambda r: (_RISK_RANK.get(r.risk, 9), r.category, r.service),
        )
        return ThirdPartySummary(
            covered=bool(rows),
            vendors=len(vendors),
            high_risk=sum(1 for r in vendors if r.risk == VendorRisk.HIGH.value),
            tenants=sum(1 for r in vendors if r.tenant),
            categories=_counts((r.category for r in vendors), CATEGORY_LABELS),
            sources=_counts((s for r in vendors for s in r.sources), SOURCE_LABELS),
            rows=[
                ThirdPartyVendorRead.model_validate(r, from_attributes=True)
                for r in vendors[:MAX_ROWS]
            ],
        )

    async def overview(self, project_id: UUID, scope: ScopeLike) -> IntelOverview:
        dns = await self.dns(project_id, scope)
        tls = await self.tls(project_id, scope)
        cloud = await self.cloud(project_id, scope)
        third = await self.third_party(project_id, scope)
        for part in (dns, tls, cloud, third):
            part.rows = []
        return IntelOverview(dns=dns, tls=tls, cloud=cloud, third_party=third)
