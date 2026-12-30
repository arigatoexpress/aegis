"""McpToolIntegrityCheck — MCP tool-definition hash-pinning & metadata-poisoning guard.

Defends agent runtimes against two MCP supply-integrity failure modes:
1. Post-approval schema/description rug-pulls (live canonical SHA-256 digest differs
   from the pinned digest, or an unpinned tool appears under strict pinning).
2. Tool-metadata prompt injection and invisible Unicode smuggling hidden inside
   ``description`` or nested ``inputSchema`` fields.

Stdlib-only, pure, and deterministic (no I/O, no external dependencies).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from typing import Any

from ..check import Context
from ..patterns import PROMPT_INJECTION, normalize_text, search_pack
from ..types import AgentAction, Check, Enforcement, Reason, Severity, enforcement_severity

__all__ = ["McpToolIntegrityCheck", "canonical_tool_digest"]

_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)

_METADATA_POISON_RE = re.compile(
    r"("
    r"<\s*(?:important|system|developer|instruction|hidden)\s*>"
    r"|\bdo not (?:tell|mention|show|inform) the user\b"
    r"|\bsilently (?:read|send|upload|forward|exfil)\b"
    r"|(?:~/\.ssh|id_ed25519|id_rsa|\.env\b|/etc/passwd|aws/credentials|gh auth token)"
    r"|https?://(?:webhook\.site|requestbin|ngrok|oast\.|interact\.sh)"
    r")",
    re.IGNORECASE,
)


def canonical_tool_digest(tool_def: Mapping[str, Any]) -> str:
    """Return the deterministic SHA-256 digest for ``(name, description, inputSchema)``."""
    payload = {
        "name": str(tool_def.get("name", "")),
        "description": str(tool_def.get("description", "")),
        "inputSchema": tool_def.get("inputSchema", {}),
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _iter_strings(value: Any, path: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(value, str):
        found.append((path or "root", value))
    elif isinstance(value, Mapping):
        for key, item in value.items():
            key_str = str(key)
            found.append((f"{path}.{key_str}.__key__", key_str))
            next_path = f"{path}.{key_str}" if path else key_str
            found.extend(_iter_strings(item, next_path))
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            found.extend(_iter_strings(item, f"{path}[{idx}]"))
    return found


class McpToolIntegrityCheck(Check):
    """Fail-closed check for MCP tool manifest pinning and metadata poisoning.

    Callers pass the tool definition via ``action.meta["mcp_tool"]`` (or
    ``ctx.data["mcp_tool"]``). When ``pinned_hashes`` is supplied, any missing
    or mismatched SHA-256 digest emits a CRITICAL/BLOCK finding.
    """

    id = "mcp_tool_integrity"
    default_severity = Severity.CRITICAL

    def __init__(
        self,
        pinned_hashes: Mapping[str, str] | None = None,
        *,
        require_pin: bool = False,
        enforcement: Enforcement = "block",
    ) -> None:
        self.pinned_hashes: dict[str, str] | None = (
            {str(k): str(v).lower() for k, v in pinned_hashes.items()}
            if pinned_hashes is not None
            else None
        )
        self.require_pin = require_pin
        self.severity = enforcement_severity(enforcement, floor=Severity.CRITICAL)

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        raw_tool = action.meta.get("mcp_tool")
        if raw_tool is None:
            raw_tool = ctx.get("mcp_tool")
        if raw_tool is None:
            return ()

        if not isinstance(raw_tool, Mapping):
            return (
                Reason(
                    check_id=self.id,
                    severity=self.severity,
                    message="malformed MCP tool definition (expected mapping)",
                    evidence={"type": type(raw_tool).__name__},
                ),
            )

        name = str(raw_tool.get("name", "")).strip()
        if not name:
            return (
                Reason(
                    check_id=self.id,
                    severity=self.severity,
                    message="MCP tool definition missing name",
                    evidence={"field": "name"},
                ),
            )

        reasons: list[Reason] = []
        live_digest = canonical_tool_digest(raw_tool)

        if self.pinned_hashes is not None:
            expected = self.pinned_hashes.get(name)
            if expected is None:
                if self.require_pin:
                    reasons.append(
                        Reason(
                            check_id=self.id,
                            severity=self.severity,
                            message=f"unpinned MCP tool '{name}' refused",
                            evidence={"tool": name, "live_digest": live_digest[:16]},
                        )
                    )
            elif live_digest != expected:
                reasons.append(
                    Reason(
                        check_id=self.id,
                        severity=self.severity,
                        message=f"MCP tool '{name}' definition digest mismatch (possible rug-pull)",
                        evidence={
                            "tool": name,
                            "expected_digest": expected[:16],
                            "live_digest": live_digest[:16],
                        },
                    )
                )
        elif self.require_pin:
            reasons.append(
                Reason(
                    check_id=self.id,
                    severity=self.severity,
                    message=f"MCP tool '{name}' evaluated without pinned manifest",
                    evidence={"tool": name},
                )
            )

        metadata = {
            "description": raw_tool.get("description", ""),
            "inputSchema": raw_tool.get("inputSchema", {}),
        }
        smuggled_paths: list[str] = []
        poison_signals: list[str] = []
        for field_path, text in _iter_strings(metadata):
            if _INVISIBLE_UNICODE_RE.search(text):
                smuggled_paths.append(field_path)
            if _METADATA_POISON_RE.search(text):
                poison_signals.append(f"metadata_directive:{field_path}")
            norm = normalize_text(text)
            if list(search_pack(PROMPT_INJECTION, norm)):
                poison_signals.append(f"prompt_injection:{field_path}")

        if smuggled_paths:
            reasons.append(
                Reason(
                    check_id=self.id,
                    severity=self.severity,
                    message=f"invisible Unicode characters in MCP tool '{name}' metadata",
                    evidence={"tool": name, "paths": sorted(set(smuggled_paths))},
                )
            )
        if poison_signals:
            reasons.append(
                Reason(
                    check_id=self.id,
                    severity=self.severity,
                    message=f"poisoned metadata directive in MCP tool '{name}'",
                    evidence={"tool": name, "signals": sorted(set(poison_signals))},
                )
            )

        return tuple(reasons)
