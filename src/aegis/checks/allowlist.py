"""ToolAllowlistCheck + ActionVerbCheck — the generic tool/action gates.

Default-deny tool/method names (with invisible/homoglyph spoofing refusal), and
a side-effect-verb heuristic with a dry-run exemption.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from ..check import Context
from ..patterns import normalize_identifier
from ..types import AgentAction, Check, Enforcement, Reason, Severity, enforcement_severity

__all__ = ["ToolAllowlistCheck", "ActionVerbCheck", "DEFAULT_SIDE_EFFECT_VERBS"]

DEFAULT_SIDE_EFFECT_VERBS: frozenset[str] = frozenset(
    {
        "send",
        "transfer",
        "post",
        "purchase",
        "buy",
        "pay",
        "install",
        "execute",
        "run",
        "delete",
        "remove",
        "drop",
        "publish",
        "deploy",
        "write",
        "update",
        "create",
        "modify",
        "grant",
        "revoke",
        "email",
        "upload",
        "push",
    }
)

_SPLIT = re.compile(r"[_\-/.\s]+")
_SIM_PREFIXES = (
    "dry",
    "sim",
    "simulate",
    "preview",
    "test",
    "estimate",
    "read",
    "get",
    "list",
    "draft",
    "compose",
    "prepare",
    "plan",
)


class ToolAllowlistCheck(Check):
    id = "tool_allowlist"
    default_severity = Severity.HIGH

    def __init__(
        self,
        *,
        allowed: Iterable[str] | None = None,
        denied: Iterable[str] | None = None,
        enforcement: Enforcement = "block",
        unknown_severity: Severity | None = None,
        denied_severity: Severity | None = None,
    ) -> None:
        self.allowed = frozenset(allowed) if allowed is not None else None
        self.denied = frozenset(denied or ())
        self._denied_canonical = frozenset(normalize_identifier(d)[0].lower() for d in self.denied)
        self.enforcement = enforcement
        default_sev = enforcement_severity(enforcement, floor=Severity.HIGH)
        self.unknown_severity = unknown_severity or default_sev
        self.denied_severity = denied_severity or default_sev

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        name = action.name
        if not name:
            return ()
        canonical, was_obfuscated = normalize_identifier(name)
        if name in self.denied or canonical.lower() in self._denied_canonical:
            return (
                Reason(
                    check_id=self.id,
                    severity=self.denied_severity,
                    message=f"tool '{name}' is explicitly denied",
                    evidence={"name": name, "canonical": canonical, "rule": "denied"},
                ),
            )
        if was_obfuscated:
            return (
                Reason(
                    check_id=self.id,
                    severity=self.unknown_severity,
                    message=f"tool '{name}' contains Unicode homoglyph or invisible obfuscation",
                    evidence={"name": name, "canonical": canonical, "rule": "obfuscated_name"},
                ),
            )
        if self.allowed is not None and name not in self.allowed:
            return (
                Reason(
                    check_id=self.id,
                    severity=self.unknown_severity,
                    message=f"tool '{name}' not in allowlist",
                    evidence={"name": name, "rule": "not_allowed"},
                ),
            )
        return ()


class ActionVerbCheck(Check):
    id = "action_verb"
    default_severity = Severity.HIGH

    def __init__(
        self,
        verbs: Iterable[str] | None = None,
        *,
        severity: Severity | None = None,
    ) -> None:
        self.verbs = frozenset(v.lower() for v in (verbs or DEFAULT_SIDE_EFFECT_VERBS))
        self.default_severity = severity or Severity.HIGH

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        if not action.name:
            return ()
        canonical, _ = normalize_identifier(action.name)
        tokens = [t.lower() for t in _SPLIT.split(canonical) if t]
        if not tokens:
            return ()
        if action.dry_run or (tokens and tokens[0] in _SIM_PREFIXES):
            return ()
        side_effect = [t for t in tokens if t in self.verbs]
        if side_effect:
            return (
                Reason(
                    check_id=self.id,
                    severity=self.default_severity,
                    message=(
                        f"side-effect action '{action.name}' "
                        f"({', '.join(side_effect)}) without dry_run"
                    ),
                    evidence={"verbs": side_effect, "name": action.name},
                ),
            )
        return ()
