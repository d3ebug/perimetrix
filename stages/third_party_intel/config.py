from __future__ import annotations

from pydantic import Field

from stages.config import StageConfig, advanced


class ThirdPartyIntelConfig(StageConfig):
    enabled: bool = Field(
        default=True,
        title="Third-party intelligence",
        description=(
            "Map the vendors a target depends on from its pages, headers, mail "
            "records, CNAMEs and domain-verification records."
        ),
    )
    tenant_probes: bool = advanced(
        default=True,
        title="Probe SaaS tenants",
        description=(
            "Ask well-known SaaS products whether a tenant named after the target "
            "exists, such as acme.slack.com. Sends one request per product."
        ),
    )
