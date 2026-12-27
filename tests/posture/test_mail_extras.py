"""BIMI, DANE for SMTP and the mail grade."""

from __future__ import annotations

import pytest

from shared.definitions.domain_posture import PostureCheck as C
from shared.services.domain_posture import evaluate
from shared.services.domain_posture.grade import mail_score
from shared.services.domain_posture.records import ZoneRecords
from shared.services.domain_posture.tlsa import TlsaAnswer, tlsa_name

pytestmark = pytest.mark.posture

_SPF = "v=spf1 include:_spf.google.com -all"


def _zone(**kw) -> ZoneRecords:
    base = {
        "zone": "acme.com",
        "answered": True,
        "txt": [_SPF],
        "mx": ["mx1.acme.com"],
        "dmarc": ["v=DMARC1; p=reject; rua=mailto:d@acme.com"],
        "mta_sts": ["v=STSv1; id=1"],
        "tls_rpt": ["v=TLSRPTv1; rua=mailto:t@acme.com"],
        "caa": ['0 issue "letsencrypt.org"'],
        "dnssec": "signed",
        "dkim": {"google": "v=DKIM1; p=abc"},
    }
    base.update(kw)
    return ZoneRecords(**base)


def test_bimi_is_only_judged_behind_an_enforcing_dmarc():
    lax = evaluate(_zone(dmarc=["v=DMARC1; p=none; rua=mailto:d@acme.com"]))
    assert C.BIMI_MISSING not in lax.checked
    strict = evaluate(_zone())
    assert C.BIMI_MISSING in strict.issues


def test_bimi_without_a_certificate_is_flagged_and_its_logo_kept():
    rec = _zone(bimi=["v=BIMI1; l=https://acme.com/logo.svg; a="])
    posture = evaluate(rec)
    assert posture.bimi_logo == "https://acme.com/logo.svg"
    assert C.BIMI_NO_CERTIFICATE in posture.issues
    assert C.BIMI_MISSING not in posture.issues
    signed = evaluate(_zone(bimi=["v=BIMI1; l=https://x/l.svg; a=https://x/vmc.pem"]))
    assert C.BIMI_NO_CERTIFICATE not in signed.issues


def test_dane_counts_exchanges_with_validated_tlsa():
    none = evaluate(_zone(tlsa={"mx1.acme.com": TlsaAnswer(asked=True)}))
    assert C.DANE_MISSING in none.issues
    good = evaluate(
        _zone(tlsa={"mx1.acme.com": TlsaAnswer(asked=True, records=1, validated=True)})
    )
    assert good.dane_exchanges == ["mx1.acme.com"]
    assert C.DANE_MISSING not in good.issues
    assert C.DANE_UNVALIDATED not in good.issues
    bad = evaluate(
        _zone(tlsa={"mx1.acme.com": TlsaAnswer(asked=True, records=1, validated=False)})
    )
    assert C.DANE_UNVALIDATED in bad.issues


def test_dane_is_not_judged_when_no_resolver_answered():
    posture = evaluate(_zone(tlsa={"mx1.acme.com": TlsaAnswer(asked=False)}))
    assert C.DANE_MISSING not in posture.checked


def test_the_tlsa_name_is_port_25_under_the_exchange():
    assert tlsa_name("MX1.Acme.com.") == "_25._tcp.mx1.acme.com"


def test_mail_grade_bands():
    assert mail_score([]) == (100, "A")
    assert mail_score([C.BIMI_MISSING.value, C.DANE_MISSING.value])[1] == "A"
    assert mail_score([C.DMARC_NONE.value])[1] == "D"
    assert mail_score([C.SPF_MISSING.value, C.DMARC_MISSING.value])[1] == "F"
