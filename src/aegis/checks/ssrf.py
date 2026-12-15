"""SsrfCheck — Server-Side Request Forgery & cloud metadata guard (OWASP LLM01/LLM06).

Blocks outbound tool/message targets aimed at cloud instance metadata services
(169.254.169.254, metadata.google.internal, 100.100.100.200, fd00:ec2::254),
loopback, private RFC1918 networks, link-local ranges, CGNAT/Tailnet
100.64.0.0/10, and dangerous non-HTTP schemes (file:, gopher:, dict:) including
decimal/hex/octal/IPv6-transition obfuscation, double URL-encoding, backslash
delimiters, and Unicode NFKC host tricks. Pure stdlib.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from typing import Any
from urllib.parse import unquote, urlparse

from ..check import Context
from ..types import AgentAction, Check, Enforcement, Reason, Severity, enforcement_severity

__all__ = ["SsrfCheck"]

_DANGEROUS_SCHEMES = frozenset({"file", "gopher", "dict", "ftp", "ldap", "ldaps"})
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)
_METADATA_SUFFIXES = (
    ".metadata.google.internal",
    ".metadata.goog",
    ".metadata.azure.internal",
)
_METADATA_IPS = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254"})
_URL_KEYS = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "href",
        "webhook",
        "callback",
        "target",
        "host",
        "base_url",
        "redirect",
        "redirect_uri",
    }
)
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_HTTP_SLASH_RE = re.compile(r"^(https?|wss?):[/\\]+", re.IGNORECASE)
_DOT_EQUIV = str.maketrans({"。": ".", "．": ".", "｡": "."})


def _unquote_stable(value: str, *, max_rounds: int = 3) -> str:
    cur = value
    for _ in range(max_rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_ctrl_ws(value: str) -> str:
    return "".join(
        ch
        for ch in value
        if not ch.isspace() and unicodedata.category(ch) not in ("Cc", "Cf")
    )


def _normalize_host(host: str) -> str:
    decoded = _unquote_stable(host)
    norm = unicodedata.normalize("NFKC", decoded).translate(_DOT_EQUIV)
    return _strip_ctrl_ws(norm).lower().rstrip(".")


def _unwrap_embedded_ipv4(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    cur: ipaddress.IPv4Address | ipaddress.IPv6Address = ip
    for _ in range(2):
        if not isinstance(cur, ipaddress.IPv6Address):
            break
        if cur.ipv4_mapped is not None:
            cur = cur.ipv4_mapped
        elif cur.sixtofour is not None:
            cur = cur.sixtofour
        elif cur in _NAT64_WELL_KNOWN or cur in _NAT64_LOCAL:
            cur = ipaddress.IPv4Address(int(cur) & 0xFFFFFFFF)
        elif 2 <= int(cur) <= 0xFFFFFFFF:
            cur = ipaddress.IPv4Address(int(cur))
        else:
            break
    return cur


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    raw = _normalize_host(host).strip("[]").split("%", 1)[0]
    if not raw:
        return None
    try:
        return _unwrap_embedded_ipv4(ipaddress.ip_address(raw))
    except ValueError:
        pass

    for prefix in ("::ffff:", "0:0:0:0:0:ffff:"):
        if raw.startswith(prefix):
            inner = _parse_obfuscated_ip(raw[len(prefix) :])
            if isinstance(inner, ipaddress.IPv4Address):
                return inner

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


def _host_from_netloc(netloc: str) -> str:
    if not netloc:
        return ""
    authority = _unquote_stable(netloc).rsplit("@", 1)[-1]
    authority = _strip_ctrl_ws(unicodedata.normalize("NFKC", authority).translate(_DOT_EQUIV))
    if not authority:
        return ""
    if authority.startswith("["):
        end = authority.find("]")
        if end != -1:
            return authority[1:end].lower().rstrip(".")
        return authority.lstrip("[").lower().rstrip(".")
    if authority.count(":") == 1:
        host, _port = authority.split(":", 1)
        return host.lower().rstrip(".")
    return authority.lower().rstrip(".")


def _extract_schemes_and_hosts(raw: str) -> tuple[list[str], list[str], bool]:
    compact = _strip_ctrl_ws(raw)
    if not compact:
        return [], [], False

    schemes: list[str] = []
    hosts: list[str] = []
    malformed = False

    variants: list[str] = []
    for base in (compact, _unquote_stable(compact)):
        for cand in (base, base.replace("\\", "/")):
            if cand and cand not in variants:
                variants.append(cand)

    for cand in variants:
        m = _SCHEME_RE.match(cand)
        if m:
            sch = m.group(1).lower()
            if sch in _DANGEROUS_SCHEMES and sch not in schemes:
                schemes.append(sch)

    parse_urls: list[str] = []
    for cand in variants:
        normalized = _HTTP_SLASH_RE.sub(r"\1://", cand)
        if "://" in normalized:
            parse_urls.append(normalized)
        elif not _SCHEME_RE.match(normalized):
            parse_urls.append("//" + normalized)
        else:
            # Handle bare host:port like localhost:8080 or 127.0.0.1:11434 when not a scheme URL
            m = _SCHEME_RE.match(normalized)
            if m and m.group(1).lower() not in _DANGEROUS_SCHEMES:
                parse_urls.append("//" + normalized)

    for url in parse_urls:
        try:
            parsed = urlparse(url)
            p_scheme = parsed.scheme.lower()
            if p_scheme in _DANGEROUS_SCHEMES and p_scheme not in schemes:
                schemes.append(p_scheme)
            if parsed.netloc:
                h_netloc = _host_from_netloc(parsed.netloc)
                if h_netloc and h_netloc not in hosts:
                    hosts.append(h_netloc)
            p_host = parsed.hostname
            if p_host:
                h_norm = _normalize_host(p_host)
                if h_norm and h_norm not in hosts:
                    hosts.append(h_norm)
        except ValueError:
            malformed = True
            # Fallback authority extraction when urlparse rejects bracketed obfuscated IPs
            after = url.split("://", 1)[1] if "://" in url else url.lstrip("/")
            auth = after.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            h_fb = _host_from_netloc(auth)
            if h_fb and h_fb not in hosts:
                hosts.append(h_fb)

    return schemes, hosts, malformed


def _iter_keyed_values(obj: Any, parent_key: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(obj, str):
        yield parent_key, obj
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            yield from _iter_keyed_values(v, str(k).lower())
    elif isinstance(obj, (list, tuple, set)):
        for v in obj:
            yield from _iter_keyed_values(v, parent_key)
    elif obj is not None:
        yield parent_key, str(obj)


def _candidate_targets(action: AgentAction) -> list[str]:
    targets: list[str] = []
    if action.target:
        targets.append(action.target)
    for lk, leaf in _iter_keyed_values(action.args):
        s = leaf.strip()
        if not s:
            continue
        compact = _strip_ctrl_ws(s)
        m = _SCHEME_RE.match(compact)
        has_explicit_scheme = bool(
            m and (m.group(1).lower() in _DANGEROUS_SCHEMES or m.group(1).lower() in {"http", "https", "ws", "wss"})
        )
        if lk in _URL_KEYS or "://" in s or ":\\" in s or has_explicit_scheme:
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

    def _evaluate_host(self, host: str) -> Reason | None:
        if host in _METADATA_HOSTS or any(host.endswith(suf) for suf in _METADATA_SUFFIXES):
            return Reason(
                check_id=self.id,
                severity=self.default_severity,
                message=f"cloud metadata target '{host}' blocked (SSRF)",
                evidence={"host": host, "rule": "metadata"},
            )

        ip = _parse_obfuscated_ip(host)
        if ip is not None:
            if str(ip) in _METADATA_IPS:
                return Reason(
                    check_id=self.id,
                    severity=self.default_severity,
                    message=f"cloud metadata target '{ip}' blocked (SSRF)",
                    evidence={"host": host, "resolved_ip": str(ip), "rule": "metadata"},
                )
            if ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                return Reason(
                    check_id=self.id,
                    severity=self.default_severity,
                    message=f"non-public IP target '{ip}' blocked (SSRF)",
                    evidence={"host": host, "resolved_ip": str(ip), "rule": "non_public_ip"},
                )
            if ip.is_loopback:
                if self.allow_localhost:
                    return None
                return Reason(
                    check_id=self.id,
                    severity=self.default_severity,
                    message=f"non-public IP target '{ip}' blocked (SSRF)",
                    evidence={"host": host, "resolved_ip": str(ip), "rule": "non_public_ip"},
                )
            if ip.is_private or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET):
                if self.allow_private:
                    return None
                return Reason(
                    check_id=self.id,
                    severity=self.default_severity,
                    message=f"non-public IP target '{ip}' blocked (SSRF)",
                    evidence={"host": host, "resolved_ip": str(ip), "rule": "non_public_ip"},
                )
            return None

        if not self.allow_localhost and (
            host == "localhost" or host.endswith(".localhost") or host == "localhost.localdomain"
        ):
            return Reason(
                check_id=self.id,
                severity=self.default_severity,
                message=f"loopback host '{host}' blocked (SSRF)",
                evidence={"host": host, "rule": "loopback"},
            )

        if not self.allow_private and (host.endswith(".internal") or host.endswith(".local")):
            return Reason(
                check_id=self.id,
                severity=self.default_severity,
                message=f"internal host '{host}' blocked (SSRF)",
                evidence={"host": host, "rule": "internal_host"},
            )

        return None

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        reasons: list[Reason] = []
        seen: set[str] = set()
        for raw in _candidate_targets(action):
            if raw in seen:
                continue
            seen.add(raw)
            schemes, hosts, malformed = _extract_schemes_and_hosts(raw)
            if schemes:
                scheme = schemes[0]
                reasons.append(
                    Reason(
                        check_id=self.id,
                        severity=self.default_severity,
                        message=f"dangerous URI scheme '{scheme}' blocked (SSRF risk)",
                        evidence={"target": raw, "scheme": scheme},
                    )
                )
                continue

            blocked = False
            for host in hosts:
                reason = self._evaluate_host(host)
                if reason is not None:
                    reasons.append(reason)
                    blocked = True
                    break

            if not blocked and malformed:
                reasons.append(
                    Reason(
                        check_id=self.id,
                        severity=self.default_severity,
                        message="malformed URL host blocked (SSRF)",
                        evidence={"target": raw, "rule": "malformed_url"},
                    )
                )
        return reasons
