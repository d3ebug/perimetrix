"""DNS tiers, TLS grades, cloud classification and vendor matching."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from shared.definitions.intel import HostTier, TlsIssue
from shared.services.intel import cloud, dns_tier, tls_grade, vendors
from shared.services.intel.dns_tier import AddressFacts
from shared.services.intel.names import hosts_in, url_host
from stages.registry import execution_plan, stage_by_name

pytestmark = pytest.mark.pipeline

NOW = datetime(2026, 12, 27, tzinfo=UTC)


# ---------- DNS tiers


def test_an_edge_in_the_cname_chain_beats_the_cloud_asn_under_it():
    tier = dns_tier.classify(
        [AddressFacts("13.32.0.1", 16509)], ["d111.cloudfront.net"]
    )
    assert tier.tier == HostTier.CDN.value
    assert tier.provider == "AWS"
    assert tier.reason == "cname"


def test_cloud_compute_is_read_off_the_asn():
    tier = dns_tier.classify([AddressFacts("34.1.1.1", 15169)], [])
    assert (tier.tier, tier.provider) == (HostTier.CLOUD.value, "GCP")


def test_cdncheck_names_the_edge_when_the_asn_is_unknown():
    tier = dns_tier.classify([AddressFacts("9.9.9.9", 1, None, "incapsula", "waf")], [])
    assert (tier.tier, tier.provider) == (HostTier.CDN.value, "Imperva")


def test_a_name_with_no_answer_is_unresolved():
    assert dns_tier.classify([], []).tier == HostTier.UNRESOLVED.value


def test_an_unknown_network_is_direct_with_its_operator_guessed():
    tier = dns_tier.classify(
        [AddressFacts("5.5.5.5", 65000, "Hetzner Online GmbH")], []
    )
    assert (tier.tier, tier.provider) == (HostTier.DIRECT.value, "Hetzner")


# ---------- TLS grades


def _obs(**kw) -> tls_grade.TlsObservation:
    base = {
        "reached": True,
        "negotiated": "tls13",
        "versions": ["tls12", "tls13"],
        "not_after": NOW + timedelta(days=200),
        "enumerated": True,
    }
    base.update(kw)
    return tls_grade.TlsObservation(**base)


def test_a_clean_tls13_endpoint_earns_a_plus():
    verdict = tls_grade.grade(_obs(), NOW)
    assert verdict.grade == "A+"
    assert verdict.issues == []
    assert verdict.days_left == 200


def test_no_tls13_keeps_an_a_and_says_why():
    verdict = tls_grade.grade(_obs(negotiated="tls12", versions=["tls12"]), NOW)
    assert verdict.grade == "A"
    assert verdict.issues == [TlsIssue.NO_TLS13.value]


@pytest.mark.parametrize(
    ("change", "letter", "issue"),
    [
        ({"reached": False}, "F", TlsIssue.HANDSHAKE_FAILED),
        ({"not_after": NOW - timedelta(days=1)}, "F", TlsIssue.EXPIRED),
        ({"versions": ["ssl30", "tls12", "tls13"]}, "F", TlsIssue.SSL3_ENABLED),
        (
            {"insecure_ciphers": ["TLS_RSA_WITH_NULL_SHA"]},
            "F",
            TlsIssue.INSECURE_CIPHER,
        ),
        ({"self_signed": True}, "C", TlsIssue.SELF_SIGNED),
        ({"mismatched": True}, "C", TlsIssue.NAME_MISMATCH),
        ({"versions": ["tls10", "tls12", "tls13"]}, "C", TlsIssue.TLS10_ENABLED),
        ({"versions": ["tls11", "tls12", "tls13"]}, "B", TlsIssue.TLS11_ENABLED),
        (
            {"weak_ciphers": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]},
            "B",
            TlsIssue.WEAK_CIPHER,
        ),
        ({"not_after": NOW + timedelta(days=10)}, "B", TlsIssue.EXPIRING_SOON),
        ({"signature_algorithm": "SHA1-RSA"}, "B", TlsIssue.WEAK_SIGNATURE),
    ],
)
def test_each_issue_caps_the_grade(change, letter, issue):
    verdict = tls_grade.grade(_obs(**change), NOW)
    assert verdict.grade == letter
    assert issue.value in verdict.issues


def test_tls10_with_weak_suites_drops_to_d():
    verdict = tls_grade.grade(
        _obs(versions=["tls10", "tls12"], weak_ciphers=["RC2"], negotiated="tls12"),
        NOW,
    )
    assert verdict.grade == "D"


def test_version_spellings_from_either_probe_agree():
    assert tls_grade.version_key("TLS 1.2") == tls_grade.version_key("tls12") == "tls12"
    assert tls_grade.version_key("TLSv1.3") == "tls13"
    assert tls_grade.version_key("bogus") is None


# ---------- cloud assets


def test_a_storage_bucket_is_named_and_left_unshielded():
    found = cloud.classify(
        cloud.CloudSignals("files.acme.com", ["acme-files.s3.amazonaws.com"])
    )
    assert found is not None
    assert (found.provider, found.service, found.resource_type) == (
        "AWS",
        "S3",
        "object_storage",
    )
    assert found.storage == "S3"
    assert found.shielded is False
    assert found.origin_exposed is False


def test_a_platform_app_behind_cloudflare_is_shielded():
    found = cloud.classify(
        cloud.CloudSignals(
            "app.acme.com",
            ["acme.herokuapp.com"],
            [AddressFacts("104.16.0.1", 13335)],
        )
    )
    assert found is not None
    assert found.provider == "Heroku"
    assert found.shield == "Cloudflare"
    assert found.origin_exposed is False


def test_compute_reached_directly_is_an_exposed_origin():
    found = cloud.classify(
        cloud.CloudSignals("api.acme.com", [], [AddressFacts("3.3.3.3", 16509)])
    )
    assert found is not None
    assert found.resource_type == "compute"
    assert found.origin_exposed is True


def test_a_waf_reported_by_the_web_probe_counts_as_a_shield():
    found = cloud.classify(
        cloud.CloudSignals(
            "api.acme.com", [], [AddressFacts("3.3.3.3", 16509)], waf="AWS WAF"
        )
    )
    assert found is not None
    assert found.shielded is True
    assert found.origin_exposed is False


def test_a_host_with_no_cloud_sign_is_left_out():
    assert (
        cloud.classify(
            cloud.CloudSignals("www.acme.com", [], [AddressFacts("8.8.4.4", 65001)])
        )
        is None
    )


# ---------- third parties


def test_vendor_fragments_match_names_and_their_parents_only():
    assert vendors.match("js.stripe.com").name == "Stripe"
    assert vendors.match("stripe.com").name == "Stripe"
    assert vendors.match("notstripe.com") is None
    assert vendors.match("alt2.aspmx.l.google.com").name == "Google Workspace"
    assert vendors.match("www.google.com") is None
    assert vendors.match("10.0.0.1") is None


def test_the_ledger_skips_the_targets_own_zones_and_merges_sources():
    ledger = vendors.VendorLedger({"acme.com"})
    assert ledger.add_domain("cdn.acme.com", "csp", "www.acme.com") is False
    assert ledger.add_domain("www.googletagmanager.com", "csp", "www.acme.com")
    assert ledger.add_domain("www.googletagmanager.com", "script", "shop.acme.com")
    hit = ledger.hits["Google Tag Manager"]
    assert hit.sources == {"csp", "script"}
    assert hit.seen_on == {"www.acme.com", "shop.acme.com"}


def test_a_verification_record_names_the_service():
    ledger = vendors.VendorLedger({"acme.com"})
    assert ledger.add_verification('"atlassian-domain-verification=abc"', "acme.com")
    assert ledger.hits["Atlassian Cloud"].sources == {"txt_verification"}
    assert not ledger.add_verification("v=spf1 -all", "acme.com")


def test_hostnames_are_pulled_out_of_headers_and_urls():
    csp = "default-src 'self'; script-src https://js.stripe.com *.hotjar.com 'unsafe-inline'"
    assert {"js.stripe.com", "hotjar.com"} <= hosts_in(csp)
    assert url_host("https://Cdn.Example.com:8443/x?y") == "cdn.example.com"
    assert url_host("not a url") is None


# ---------- placement


def test_the_new_stages_run_after_what_they_read():
    by_name = stage_by_name()
    plan = execution_plan()
    step = {name: i for i, names in enumerate(plan) for name in names}
    assert step["dns_intelligence"] > step["cdn_check"]
    assert step["cloud_assets"] > step["dns_intelligence"]
    assert step["cloud_assets"] > step["waf_detect"]
    assert step["tls_analysis"] > step["http_probe"]
    assert step["third_party_intel"] > step["url_discovery"]
    assert by_name["cloud_assets"].touches_target is False
    for name in ("dns_intelligence", "tls_analysis", "third_party_intel"):
        assert by_name[name].passive_capable is True


def test_a_name_that_does_not_resolve_is_no_exposed_origin():
    found = cloud.classify(
        cloud.CloudSignals("old.acme.com", ["acme-old.herokuapp.com"])
    )
    assert found is not None
    assert found.provider == "Heroku"
    assert found.origin_exposed is False
