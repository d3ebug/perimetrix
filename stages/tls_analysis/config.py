from __future__ import annotations

from pydantic import Field

from stages.config import StageConfig, advanced


class TlsAnalysisConfig(StageConfig):
    enabled: bool = Field(
        default=True,
        title="TLS analysis",
        description=(
            "Grade every HTTPS endpoint from A+ to F on its protocol versions, "
            "cipher suites and certificate."
        ),
    )
    enumerate: bool = advanced(
        default=True,
        title="Enumerate versions and ciphers",
        description=(
            "Try each TLS version and weak suite against the endpoint. Off, the "
            "grade comes from the handshake the web probe already made."
        ),
    )
