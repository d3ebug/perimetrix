from __future__ import annotations

from pydantic import Field

from stages.config import StageConfig


class CloudAssetsConfig(StageConfig):
    enabled: bool = Field(
        default=True,
        title="Cloud asset discovery",
        description=(
            "Name the cloud provider, service and edge shield behind each host, "
            "and flag origins reachable without a WAF in front."
        ),
    )
