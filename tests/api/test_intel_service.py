"""The cloud, TLS and third-party stages write rows the intel views read back."""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.services.intel import IntelService
from shared.enums.ip import IpSource
from shared.enums.scan import Intensity
from shared.enums.target import TargetType
from shared.models.http_asset import HttpAsset
from shared.models.intel import DnsIntelHost
from shared.models.ip_address import IpAddress
from shared.models.subdomain import Subdomain
from shared.services.scan_resolve import ResolvedScanConfig
from stages.base import StageContext
from stages.cloud_assets.stage import CloudAssetsStage
from stages.third_party_intel.stage import ThirdPartyIntelStage
from stages.tls_analysis.stage import TlsAnalysisStage

pytestmark = pytest.mark.api

_CSP = "default-src 'self'; script-src https://js.stripe.com https://www.googletagmanager.com"
_BODY = '<html><script src="https://widget.intercom.io/w.js"></script><link href="//fonts.googleapis.com/css"></html>'


def _run(stage_cls, estate, sid, tid):
    def run(sync_session):
        stage = stage_cls.__new__(stage_cls)
        stage.session = sync_session
        stage.ctx = StageContext(
            scan_id=sid,
            target_id=tid,
            project_id=estate.project_id,
            target_value="acme.com",
            target_type=TargetType.DOMAIN.value,
            resolved=ResolvedScanConfig(
                target_value="acme.com",
                target_type=TargetType.DOMAIN.value,
                intensity=Intensity.PASSIVE.value,
            ),
        )
        return stage.run()

    return run


async def _seed(estate, now):
    sid = await estate.scan("acme.com", "run", at=now)
    tid = estate.targets["acme.com"]
    common = {"project_id": estate.project_id, "scan_id": sid, "target_id": tid}
    estate.session.add_all(
        [
            Subdomain(**common, name="files.acme.com", is_active=True),
            Subdomain(**common, name="api.acme.com", is_active=True),
            Subdomain(**common, name="www.acme.com", is_active=True),
            DnsIntelHost(
                **common,
                host="files.acme.com",
                cname_chain=["acme-files.s3.amazonaws.com"],
                a=["52.1.1.1"],
                tier="cloud",
                tier_reason="asn",
            ),
            DnsIntelHost(
                **common,
                host="api.acme.com",
                a=["3.3.3.3"],
                tier="cloud",
                tier_reason="asn",
            ),
            DnsIntelHost(
                **common,
                host="www.acme.com",
                a=["104.16.0.1"],
                tier="cdn",
                tier_reason="asn",
            ),
            IpAddress(
                **common, ip="3.3.3.3", version=4, source=IpSource.SEED.value, asn=16509
            ),
            IpAddress(
                **common,
                ip="104.16.0.1",
                version=4,
                source=IpSource.SEED.value,
                asn=13335,
            ),
            HttpAsset(
                **common,
                url="https://www.acme.com/",
                host="www.acme.com",
                port=443,
                scheme="https",
                tls_version="tls13",
                tls_sans=["www.acme.com"],
                tls_not_after=now + timedelta(days=90),
                response_headers={"content-security-policy": _CSP},
                response_body=_BODY,
            ),
            HttpAsset(
                **common,
                url="https://api.acme.com/",
                host="api.acme.com",
                port=443,
                scheme="https",
                tls_version="tls12",
                tls_sans=["other.example"],
                tls_not_after=now - timedelta(days=2),
            ),
        ]
    )
    await estate.session.commit()
    return sid, tid


async def test_the_stages_fill_the_intel_views(estate, now):
    sid, tid = await _seed(estate, now)
    cloud = await estate.session.run_sync(_run(CloudAssetsStage, estate, sid, tid))
    tls = await estate.session.run_sync(_run(TlsAnalysisStage, estate, sid, tid))
    third = await estate.session.run_sync(_run(ThirdPartyIntelStage, estate, sid, tid))
    assert cloud.counts["cloud_assets"] == 3
    assert cloud.counts["cloud_origins_exposed"] == 1
    assert tls.counts["tls_endpoints"] == 2
    assert third.counts["saas_tenants"] == 0, "passive scans send no tenant probes"

    service = IntelService(estate.session)
    views = await service.cloud(estate.project_id, sid)
    by_host = {r.host: r for r in views.rows}
    assert by_host["files.acme.com"].storage == "S3"
    assert by_host["api.acme.com"].origin_exposed is True
    assert by_host["www.acme.com"].shield == "Cloudflare"
    assert views.rows[0].host == "api.acme.com", "exposed origins come first"

    graded = await service.tls(estate.project_id, sid)
    by_host = {r.host: r for r in graded.rows}
    assert by_host["www.acme.com"].grade == "A+"
    assert by_host["api.acme.com"].grade == "F"
    assert {"expired", "name_mismatch"} <= set(by_host["api.acme.com"].issues)
    assert graded.rows[0].host == "api.acme.com", "the worst grade comes first"
    assert graded.expired == 1

    vendors = await service.third_party(estate.project_id, sid)
    names = {r.service: r for r in vendors.rows}
    assert {"Stripe", "Google Tag Manager", "Intercom", "Google Fonts"} <= set(names)
    assert names["Stripe"].risk == "high"
    assert names["Stripe"].sources == ["csp"]
    assert names["Intercom"].sources == ["script"]
    assert vendors.rows[0].risk == "high"

    overview = await service.overview(estate.project_id, sid)
    assert overview.cloud.assets == 3
    assert overview.tls.endpoints == 2
    assert overview.cloud.rows == []


async def test_a_scope_with_no_scans_is_uncovered(estate):
    service = IntelService(estate.session)
    assert (await service.dns(estate.project_id, ())).covered is False
