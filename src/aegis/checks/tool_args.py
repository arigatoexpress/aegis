"""ToolArgsCheck — path traversal, sensitive file, and shell injection guard (OWASP LLM05/LLM06).

Inspects tool argument leaves (and URL-decoded forms) for directory traversal,
sensitive credential/system paths, and shell command-chaining payloads.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import unquote

from ..action import iter_values
from ..check import Context
from ..types import AgentAction, Check, Enforcement, Reason, Severity, enforcement_severity

__all__ = ["ToolArgsCheck"]

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("path_traversal", re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")),
    (
        "sensitive_file_path",
        re.compile(
            r"(?:^|[/\\])(?:\.env(?:\.[^/\\]+)?|/etc/(?:passwd|shadow|sudoers)"
            r"|\.ssh[/\\]|id_(?:rsa|ed25519|ecdsa|dsa)\b"
            r"|appdata[/\\]local[/\\]oyster\b|\.(?:pem|p12|pfx|kdbx)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "shell_subshell",
        re.compile(r"\$\([^)\n]+\)|`[^`\n]{2,}`"),
    ),
    (
        "shell_command_chain",
        re.compile(
            r"(?:;|&&|\|\|)\s*(?:rm|curl|wget|bash|sh|zsh|nc|ncat|python\d*|powershell|pwsh|cmd)\b"
            r"|\|\s*(?:bash|sh|zsh|powershell|pwsh)\b"
            r"|powershell(?:\.exe)?\s+[^\n]*-enc(?:odedcommand)?\b",
            re.IGNORECASE,
        ),
    ),
)


class ToolArgsCheck(Check):
    id = "tool_args"
    default_severity = Severity.HIGH

    def __init__(
        self,
        *,
        enforcement: Enforcement = "block",
        severity: Severity | None = None,
    ) -> None:
        self.enforcement = enforcement
        self.default_severity = severity or enforcement_severity(enforcement, floor=Severity.HIGH)

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        if not action.args:
            return ()
        matched: set[str] = set()
        for leaf in iter_values(action.args):
            surfaces = (leaf, unquote(leaf))
            for text in surfaces:
                for label, rx in _RULES:
                    if rx.search(text):
                        matched.add(label)
        if not matched:
            return ()
        labels = sorted(matched)
        return (
            Reason(
                check_id=self.id,
                severity=self.default_severity,
                message=f"unsafe tool arguments: {', '.join(labels)}",
                evidence={"labels": labels},
            ),
        )
