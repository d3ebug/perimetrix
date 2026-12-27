"""Hostname helpers shared by the intel checks."""

from __future__ import annotations

import ipaddress
import re

_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})(?![A-Za-z0-9-])"
)
_URL_HOST_RE = re.compile(r"^[a-z][a-z0-9+.-]*://([^/?#:\[\]]+)", re.IGNORECASE)


def clean(name: str) -> str:
    """Lower case, no trailing dot, no wildcard label."""
    return name.strip().lower().rstrip(".").removeprefix("*.")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def hosts_in(text: str) -> set[str]:
    """Every hostname-looking token in free text such as a CSP header."""
    if not text:
        return set()
    return {clean(m.group(1)) for m in _HOST_RE.finditer(text)}


def url_host(url: str) -> str | None:
    match = _URL_HOST_RE.match(url.strip())
    if not match:
        return None
    host = clean(match.group(1))
    return host or None


def under(name: str, suffix: str) -> bool:
    """name is suffix or sits below it."""
    name, suffix = clean(name), clean(suffix)
    return name == suffix or name.endswith("." + suffix)
