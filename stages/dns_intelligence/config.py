from __future__ import annotations

from pydantic import Field

from stages.config import StageConfig, advanced


class DnsIntelligenceConfig(StageConfig):
    enabled: bool = Field(
        default=True,
        title="DNS intelligence",
        description=(
            "Full resolution of every name: CNAME chains, reverse names, the tier "
            "each name lands on and CNAMEs left dangling."
        ),
    )
    reverse_lookups: bool = advanced(
        default=True,
        title="Reverse lookups",
        description="Ask PTR for addresses that have no reverse name yet.",
    )
