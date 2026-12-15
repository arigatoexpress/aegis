"""ToolArgsCheck — path traversal, sensitive file, and shell injection guard (OWASP LLM05/LLM06).

Inspects tool argument leaves (with iterative URL-decoding, Unicode NFKC,
zero-width/NUL stripping, and separator normalization) for directory traversal,
sensitive credential/system paths, and shell subshell/command-sequence payloads.
"""

from __future__ import annotations

import re
import unicodedata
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
            r"(?:^|[/\\])(?:"
            r"\.env(?:\.[^/\\:\s]+)?(?=$|[/\\:\s])"
            r"|etc[/\\](?:passwd|shadow|sudoers)\b"
            r"|\.ssh[/\\]|id_(?:rsa|ed25519|ecdsa|dsa)\b"
            r"|\.aws[/\\](?:credentials|config)\b"
            r"|\.kube[/\\]config\b"
            r"|\.(?:netrc|npmrc|pypirc|git-credentials)(?=$|[/\\:\s])"
            r"|appdata[/\\]local[/\\]oyster\b"
            r"|\.(?:pem|p12|pfx|kdbx)\b"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "shell_subshell",
        re.compile(r"\$\([^)]+\)|`[^`]+`"),
    ),
    (
        "shell_command_sequence",
        re.compile(
            r"(?:;|&&|\|\|)(?:\s|\$\{?IFS\}?)*(?:[/\\a-zA-Z0-9._-]*[/\\])?(?:rm|curl|wget|bash|sh|zsh|nc|ncat|python\d*|powershell|pwsh|cmd)\b"
            r"|\|(?:\s|\$\{?IFS\}?)*(?:[/\\a-zA-Z0-9._-]*[/\\])?(?:rm|curl|wget|bash|sh|zsh|nc|ncat|python\d*|powershell|pwsh|cmd)\b"
            r"|(?:^|\n)\s*(?:curl|wget|bash|sh|zsh|nc|ncat)\s+(?:https?://|-c\b|-e\b|/dev/tcp\b)"
            r"|(?:^|\s)\d*>>?\s*(?:/etc/|/tmp/|/var/|~[/\\]|\.ssh[/\\]|\.bashrc|\.profile|\.zshrc)"
            r"|powershell(?:\.exe)?\s+[^\n]*-enc(?:odedcommand)?\b",
            re.IGNORECASE,
        ),
    ),
)

_SEP_COLLAPSE = re.compile(r"/+")
_DOT_SEGMENT = re.compile(r"/(?:\./)+")


def _unquote_stable(value: str, *, max_rounds: int = 3) -> str:
    cur = value
    for _ in range(max_rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _arg_surfaces(leaf: str) -> tuple[str, ...]:
    decoded = _unquote_stable(leaf)
    nfkc = unicodedata.normalize("NFKC", decoded)
    # Drop invisible format/control chars (including zero-width & NUL) while keeping newlines/tabs
    cleaned = "".join(
        ch
        for ch in nfkc
        if ch in ("\n", "\r", "\t") or unicodedata.category(ch) not in ("Cc", "Cf")
    )
    path_norm = cleaned.replace("\\", "/")
    path_norm = _SEP_COLLAPSE.sub("/", path_norm)
    path_norm = _DOT_SEGMENT.sub("/", path_norm)
    surfaces: list[str] = []
    for candidate in (leaf, decoded, cleaned, path_norm):
        if candidate and candidate not in surfaces:
            surfaces.append(candidate)
    return tuple(surfaces)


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
            for text in _arg_surfaces(leaf):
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
