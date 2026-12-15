"""SsrfCheck — Server-Side Request Forgery & cloud metadata guard (OWASP LLM01/LLM06).

Blocks outbound tool/message targets aimed at cloud instance metadata services
(169.254.169.254, metadata.google.internal, 100.100.100.200), loopback, private
RFC1918 networks, link-local ranges, CGNAT/Tailnet 100.64.0.0/10, and dangerous
non-HTTP schemes (file://, gopher://, dict://) including decimal/hex/octal IP
obfuscation. Pure stdlib (ipaddress + urllib.parse).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from urllib.parse import urlparse

from ..action import iter_values
from ..check import Context
from ..types import AgentAction, Check, Enforcement, Reason, Severity, enforcement_severity

__all__ = ["SsrfCheck"]

_DANGEROUS_SCHEMES = frozenset({"file", "gopher", "dict", "ftp", "ldap", "ldaps"})
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "169.254.169.254",
        "100.100.100.200",
    }
)
_URL_KEYS = frozenset({"url", "uri", "endpoint", "href", "webhook", "callback", "target"})


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    raw = host.strip().strip("[]").split("%", 1)[0]
    if not raw:
        return None
    try:
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    def _parse_c_int(token: str) -> int | None:
        if not token:
            return None
        low = token.lower()
        try:
            if low.startswith("0x"):
                return int(low, 16)
            if low.startswith("0o"):
                return int(low, 8)
            if len(low) > 1 and low.startswith("0") and all(ch in "01234567" for ch in low):
                return int(low, 8)
            return int(low, 10)
        except ValueError:
            return None

    # Single decimal/hex/octal integer IPv4 (e.g. 2852039166 or 0xa9fea9fe)
    if "." not in raw and ":" not in raw:
        val = _parse_c_int(raw)
        if val is not None and 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)

    # Dotted IPv4 with C-style hex/octal octets or shorthand (e.g. 0177.0.0.1, 127.1)
    parts = raw.split(".")
    if 2 <= len(parts) <= 4:
        parsed_parts = [_parse_c_int(part) for part in parts]
        if any(v is None for v in parsed_parts):
            return None
        nums = [v for v in parsed_parts if v is not None]
        if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
        if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        if len(nums) == 3 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 255 and 0 <= nums[2] <= 0xFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
    return None


def _candidate_targets(action: AgentAction) -> list[str]:
    targets: list[str] = []
    if action.target:
        targets.append(action.target)
    for k, v in action.args.items():
        lk = str(k).lower()
        for leaf in iter_values(v):
            s = leaf.strip()
            if not s:
                continue
            if lk in _URL_KEYS or "://" in s:
                targets.append(s)
    return targets


class SsrfCheck(Check):
    id = "ssrf"
    default_severity = Severity.HIGH

    def __init__(
        self,
        *,
        allow_localhost: bool = False,
        allow_private: bool = False,
        enforcement: Enforcement = "block",
        severity: Severity | None = None,
    ) -> None:
        self.allow_localhost = allow_localhost
        self.allow_private = allow_private
        self.enforcement = enforcement
        self.default_severity = severity or enforcement_severity(enforcement, floor=Severity.HIGH)

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        reasons: list[Reason] = []
        seen: set[str] = set()
        for raw in _candidate_targets(action):
            if raw in seen:
                continue
            seen.add(raw)
            s = raw.strip()
            parsed = urlparse(s if "://" in s else "//" + s)
            scheme = parsed.scheme.lower()
            if scheme in _DANGEROUS_SCHEMES:
                reasons.append(
                    Reason(
                        check_id=self.id,
                        severity=self.default_severity,
                        message=f"dangerous URI scheme '{scheme}' blocked (SSRF risk)",
                        evidence={"target": raw, "scheme": scheme},
                    )
                )
                continue

            host = (parsed.hostname or "").lower().rstrip(".")
            if not host:
                continue

            if host in _METADATA_HOSTS:
                reasons.append(
                    Reason(
                        check_id=self.id,
                        severity=self.default_severity,
                        message=f"cloud metadata target '{host}' blocked (SSRF)",
                        evidence={"host": host, "rule": "metadata"},
                    )
                )
                continue

            if not self.allow_localhost and (
                host == "localhost" or host.endswith(".localhost") or host == "localhost.localdomain"
            ):
                reasons.append(
                    Reason(
                        check_id=self.id,
                        severity=self.default_severity,
                        message=f"loopback host '{host}' blocked (SSRF)",
                        evidence={"host": host, "rule": "loopback"},
                    )
                )
                continue

            if not self.allow_private and (host.endswith(".internal") or host.endswith(".local")):
                reasons.append(
                    Reason(
                        check_id=self.id,
                        severity=self.default_severity,
                        message=f"internal host '{host}' blocked (SSRF)",
                        evidence={"host": host, "rule": "internal_host"},
                    )
                )
                continue

            ip = _parse_obfuscated_ip(host)
            if ip is None:
                continue
            if self.allow_localhost and ip.is_loopback:
                continue
            if self.allow_private and (
                ip.is_private or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
            ):
                continue
            if (
                ip.is_loopback
                or ip.is_link_local
                or ip.is_private
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
                or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
            ):
                reasons.append(
                    Reason(
                        check_id=self.id,
                        severity=self.default_severity,
                        message=f"non-public IP target '{ip}' blocked (SSRF)",
                        evidence={"host": host, "resolved_ip": str(ip), "rule": "non_public_ip"},
                    )
                )
        return reasons
