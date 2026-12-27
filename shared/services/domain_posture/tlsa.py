"""One TLSA query per mail exchange, asked of a validating resolver.

DANE for SMTP publishes TLSA at _25._tcp.<exchange>. The record is only usable
when the answer validates, so the AD bit is kept beside the answer count.
"""

from __future__ import annotations

from dataclasses import dataclass

from shared.definitions.domain_posture import VALIDATING_RESOLVERS
from shared.services.domain_posture.dnssec import _ask

_TYPE_TLSA = 52
_RCODE_OK = 0


@dataclass(frozen=True)
class TlsaAnswer:
    asked: bool
    records: int = 0
    validated: bool = False


def tlsa_name(exchange: str, port: int = 25) -> str:
    return f"_{port}._tcp.{exchange.strip().rstrip('.').lower()}"


def tlsa_state(
    exchange: str, servers: tuple[str, ...] = VALIDATING_RESOLVERS
) -> TlsaAnswer:
    name = tlsa_name(exchange)
    for server in servers:
        answer = _ask(name, _TYPE_TLSA, server)
        if answer is None:
            continue
        rcode, ad, count = answer
        if rcode != _RCODE_OK:
            return TlsaAnswer(asked=True)
        return TlsaAnswer(asked=True, records=count, validated=ad)
    return TlsaAnswer(asked=False)
