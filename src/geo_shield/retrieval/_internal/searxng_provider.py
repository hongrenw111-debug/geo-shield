"""Optional SearXNG JSON search adapter."""

from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlparse

from .fetcher import make_http_client, validate_public_url
from .models import SearchResult

_METADATA_HOSTNAMES = frozenset({"metadata.google.internal", "metadata.goog"})
_METADATA_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
_LOCAL_NAT64_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_EMBED_NETS = (
    ipaddress.ip_network("64:ff9b::/96"),
    _LOCAL_NAT64_NET,
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
)


def _parse_int_part(part: str) -> int | None:
    if not part:
        return None
    low = part.lower()
    if low.startswith("0x"):
        if len(low) <= 2 or not all(c in "0123456789abcdef" for c in low[2:]):
            return None
        return int(low, 16)
    if low.startswith("0") and len(low) > 1:
        if not all(c in "01234567" for c in low[1:]):
            return None
        return int(low, 8)
    if not low.isdigit():
        return None
    return int(low, 10)


def _parse_legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums: list[int] = []
    for part in parts:
        val = _parse_int_part(part)
        if val is None or val < 0:
            return None
        nums.append(val)
    if len(nums) == 1:
        if nums[0] > 0xFFFFFFFF:
            return None
        packed = nums[0]
    elif len(nums) == 2:
        if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
            return None
        packed = (nums[0] << 24) | nums[1]
    elif len(nums) == 3:
        if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
            return None
        packed = (nums[0] << 24) | (nums[1] << 16) | nums[2]
    else:
        if any(v > 0xFF for v in nums):
            return None
        packed = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
    return ipaddress.IPv4Address(packed)


def _parse_host_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _parse_legacy_ipv4(host)


def _is_metadata_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None and _is_metadata_ip(addr.ipv4_mapped):
            return True
        if addr.sixtofour is not None and _is_metadata_ip(addr.sixtofour):
            return True
        if addr.teredo is not None and (
            _is_metadata_ip(addr.teredo[0]) or _is_metadata_ip(addr.teredo[1])
        ):
            return True
        if any(addr in net for net in _IPV4_EMBED_NETS):
            if _is_metadata_ip(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)):
                return True
        if addr in _LOCAL_NAT64_NET:
            raw = int(addr)
            rfc6052_48 = (((raw >> 64) & 0xFFFF) << 16) | ((raw >> 40) & 0xFFFF)
            if _is_metadata_ip(ipaddress.IPv4Address(rfc6052_48)):
                return True
    return any(addr in net for net in _METADATA_NETS)


def _is_metadata_host(host: str) -> bool:
    if host in _METADATA_HOSTNAMES:
        return True
    parsed_ip = _parse_host_ip(host)
    return parsed_ip is not None and _is_metadata_ip(parsed_ip)


def _validate_searxng_base_url(searxng_url: str) -> str:
    base = searxng_url.strip().rstrip("/")
    try:
        parsed = urlparse(base)
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid SearXNG URL: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(f"Unsupported SearXNG URL scheme '{parsed.scheme}'; only http/https allowed.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("SearXNG URL missing hostname.")
    if "%" in host:
        raise ValueError(f"Blocked scoped SearXNG host '{host}'.")
    if _is_metadata_host(host):
        raise ValueError(f"Blocked cloud metadata SearXNG host '{host}'.")

    configured = os.getenv("GEOSHIELD_SEARXNG_URL", "").strip().rstrip("/")
    if configured and base == configured:
        if _parse_host_ip(host) is None:
            try:
                infos = socket.getaddrinfo(host, None)
            except OSError:
                infos = []
            for info in infos:
                raw_ip = str(info[4][0]).split("%", 1)[0]
                try:
                    resolved_addr = ipaddress.ip_address(raw_ip)
                except ValueError:
                    continue
                if _is_metadata_ip(resolved_addr):
                    raise ValueError(
                        f"Blocked cloud metadata SearXNG host '{host}' (resolved to {resolved_addr})."
                    )
        return base

    err = validate_public_url(base)
    if err:
        raise ValueError(f"Blocked SearXNG URL: {err}")
    return base


def search_searxng(
    query: str, searxng_url: str, max_results: int = 10, timeout: float = 15.0
) -> list[SearchResult]:
    base = _validate_searxng_base_url(searxng_url)
    endpoint = f"{base}/search"
    with make_http_client(
        endpoint, timeout=timeout, follow_redirects=False, max_redirects=0
    ) as client:
        resp = client.get(endpoint, params={"q": query, "format": "json"})
        resp.raise_for_status()
        payload = resp.json()

    results: list[SearchResult] = []
    for idx, item in enumerate(payload.get("results", []), start=1):
        url = str(item.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        results.append(
            SearchResult(
                title=str(item.get("title") or url),
                url=url,
                snippet=str(item.get("content") or ""),
                rank=idx,
                engine="searxng",
            )
        )
        if len(results) >= max_results:
            break
    return results
