"""Rows written by the DNS intelligence, TLS analysis, cloud and third-party stages."""

import uuid
from datetime import datetime

from pydantic import BaseModel, Field
from sqlalchemy import BigInteger, Column
from sqlalchemy.types import JSON
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.definitions.intel import MAX_LABEL_LENGTH, MAX_NAME_LENGTH
from shared.utils.datetime import utc_now


def _json_list():
    return SQLField(default_factory=list, sa_column=Column(JSON, nullable=False))


class _ScanScoped(SQLModel):
    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    scan_id: uuid.UUID = SQLField(
        foreign_key="scans.id", index=True, ondelete="CASCADE"
    )
    target_id: uuid.UUID = SQLField(
        foreign_key="targets.id", index=True, ondelete="CASCADE"
    )
    project_id: uuid.UUID = SQLField(foreign_key="projects.id", index=True)


class DnsIntelHost(_ScanScoped, table=True):
    __tablename__ = "dns_intel_hosts"

    host: str = SQLField(max_length=MAX_NAME_LENGTH, index=True)
    zone: str | None = SQLField(default=None, max_length=MAX_NAME_LENGTH)
    a: list = _json_list()
    aaaa: list = _json_list()
    cname_chain: list = _json_list()
    ptr: list = _json_list()
    tier: str = SQLField(max_length=16, index=True)
    tier_reason: str = SQLField(max_length=16)
    provider: str | None = SQLField(default=None, max_length=MAX_LABEL_LENGTH)
    asn: int | None = SQLField(default=None, sa_type=BigInteger)
    asn_org: str | None = SQLField(default=None, max_length=255)
    dangling: bool = SQLField(default=False, index=True)
    dangling_target: str | None = SQLField(default=None, max_length=MAX_NAME_LENGTH)
    discovered_at: datetime = SQLField(default_factory=utc_now)


class TlsEndpoint(_ScanScoped, table=True):
    __tablename__ = "tls_endpoints"

    host: str = SQLField(max_length=MAX_NAME_LENGTH, index=True)
    port: int = SQLField(default=443)
    ip: str | None = SQLField(default=None, max_length=45)
    reached: bool = SQLField(default=True)
    tls_version: str | None = SQLField(default=None, max_length=20)
    cipher: str | None = SQLField(default=None, max_length=120)
    versions: list = _json_list()
    weak_ciphers: list = _json_list()
    insecure_ciphers: list = _json_list()
    subject_cn: str | None = SQLField(default=None, max_length=MAX_NAME_LENGTH)
    sans: list = _json_list()
    issuer: str | None = SQLField(default=None, max_length=MAX_NAME_LENGTH)
    signature_algorithm: str | None = SQLField(default=None, max_length=60)
    fingerprint: str | None = SQLField(default=None, max_length=80)
    not_before: datetime | None = SQLField(default=None)
    not_after: datetime | None = SQLField(default=None)
    days_left: int | None = SQLField(default=None)
    self_signed: bool = SQLField(default=False)
    wildcard: bool = SQLField(default=False)
    grade: str = SQLField(max_length=2, index=True)
    issues: list = _json_list()
    source: str = SQLField(default="tlsx", max_length=16)
    discovered_at: datetime = SQLField(default_factory=utc_now)


class CloudAsset(_ScanScoped, table=True):
    __tablename__ = "cloud_assets"

    host: str = SQLField(max_length=MAX_NAME_LENGTH, index=True)
    provider: str = SQLField(max_length=MAX_LABEL_LENGTH, index=True)
    service: str = SQLField(max_length=MAX_LABEL_LENGTH)
    resource_type: str = SQLField(max_length=32, index=True)
    shielded: bool = SQLField(default=False)
    shield: str | None = SQLField(default=None, max_length=MAX_LABEL_LENGTH)
    origin_exposed: bool = SQLField(default=False, index=True)
    load_balancer: str | None = SQLField(default=None, max_length=MAX_LABEL_LENGTH)
    storage: str | None = SQLField(default=None, max_length=MAX_LABEL_LENGTH)
    ips: list = _json_list()
    evidence: list = _json_list()
    discovered_at: datetime = SQLField(default_factory=utc_now)


class ThirdPartyVendor(_ScanScoped, table=True):
    __tablename__ = "third_party_vendors"

    service: str = SQLField(max_length=MAX_LABEL_LENGTH, index=True)
    category: str = SQLField(max_length=32, index=True)
    risk: str = SQLField(max_length=8, index=True)
    tenant: bool = SQLField(default=False)
    domains: list = _json_list()
    sources: list = _json_list()
    seen_on: list = _json_list()
    url: str | None = SQLField(default=None, max_length=MAX_NAME_LENGTH)
    status_code: int | None = SQLField(default=None)
    discovered_at: datetime = SQLField(default_factory=utc_now)


# ---------------------------------------------------------------- reads


class Count(BaseModel):
    key: str
    label: str
    count: int


class DnsIntelHostRead(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    target_id: uuid.UUID
    host: str
    zone: str | None = None
    a: list[str] = Field(default_factory=list)
    aaaa: list[str] = Field(default_factory=list)
    cname_chain: list[str] = Field(default_factory=list)
    ptr: list[str] = Field(default_factory=list)
    tier: str
    tier_reason: str
    provider: str | None = None
    asn: int | None = None
    asn_org: str | None = None
    dangling: bool = False
    dangling_target: str | None = None


class DnsIntelSummary(BaseModel):
    covered: bool = False
    hosts: int = 0
    resolving: int = 0
    dangling: int = 0
    tiers: list[Count] = Field(default_factory=list)
    providers: list[Count] = Field(default_factory=list)
    rows: list[DnsIntelHostRead] = Field(default_factory=list)


class TlsEndpointRead(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    target_id: uuid.UUID
    host: str
    port: int
    ip: str | None = None
    reached: bool = True
    tls_version: str | None = None
    cipher: str | None = None
    versions: list[str] = Field(default_factory=list)
    weak_ciphers: list[str] = Field(default_factory=list)
    insecure_ciphers: list[str] = Field(default_factory=list)
    subject_cn: str | None = None
    sans: list[str] = Field(default_factory=list)
    issuer: str | None = None
    signature_algorithm: str | None = None
    not_after: datetime | None = None
    days_left: int | None = None
    self_signed: bool = False
    wildcard: bool = False
    grade: str
    issues: list[str] = Field(default_factory=list)
    source: str = "tlsx"


class TlsSummary(BaseModel):
    covered: bool = False
    endpoints: int = 0
    expiring: int = 0
    expired: int = 0
    deprecated: int = 0
    grades: list[Count] = Field(default_factory=list)
    issues: list[Count] = Field(default_factory=list)
    issuers: list[Count] = Field(default_factory=list)
    rows: list[TlsEndpointRead] = Field(default_factory=list)


class CloudAssetRead(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    target_id: uuid.UUID
    host: str
    provider: str
    service: str
    resource_type: str
    shielded: bool = False
    shield: str | None = None
    origin_exposed: bool = False
    load_balancer: str | None = None
    storage: str | None = None
    ips: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class CloudSummary(BaseModel):
    covered: bool = False
    assets: int = 0
    shielded: int = 0
    origin_exposed: int = 0
    storage: int = 0
    providers: list[Count] = Field(default_factory=list)
    resources: list[Count] = Field(default_factory=list)
    rows: list[CloudAssetRead] = Field(default_factory=list)


class ThirdPartyVendorRead(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    target_id: uuid.UUID
    service: str
    category: str
    risk: str
    tenant: bool = False
    domains: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    seen_on: list[str] = Field(default_factory=list)
    url: str | None = None
    status_code: int | None = None


class ThirdPartySummary(BaseModel):
    covered: bool = False
    vendors: int = 0
    high_risk: int = 0
    tenants: int = 0
    categories: list[Count] = Field(default_factory=list)
    sources: list[Count] = Field(default_factory=list)
    rows: list[ThirdPartyVendorRead] = Field(default_factory=list)


class IntelOverview(BaseModel):
    """One line per area for the intelligence hub."""

    dns: DnsIntelSummary = Field(default_factory=DnsIntelSummary)
    tls: TlsSummary = Field(default_factory=TlsSummary)
    cloud: CloudSummary = Field(default_factory=CloudSummary)
    third_party: ThirdPartySummary = Field(default_factory=ThirdPartySummary)
