"""ToolArgsCheck — path traversal, sensitive file, bidi, and shell injection guard (OWASP LLM05/LLM06).

Inspects tool argument leaves (with iterative URL-decoding, Unicode NFKC,
zero-width/variation-selector/filler/NUL stripping, homoglyph folding, Trojan-Source
bidi override detection, and separator normalization) for directory traversal,
sensitive credential/system paths, and shell subshell/command-sequence payloads.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from urllib.parse import unquote

from ..action import iter_values
from ..check import Context
from ..patterns import contains_bidi_override, fold_homoglyphs, strip_invisible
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
            r"(?:;|&&|\|\|)(?:\s|\$\{?IFS\}?)*(?:[/\\a-zA-Z0-9._-]*[/\\])?(?:rm|curl|wget|bash|sh|zsh|nc|ncat|python\d*|powershell|pwsh|cmd|node|perl|ruby|php|awk|find|xargs|chmod|chown|env|id|whoami|uname|cat|base64|certutil|mshta|rundll32)\b"
            r"|\|(?:\s|\$\{?IFS\}?)*(?:[/\\a-zA-Z0-9._-]*[/\\])?(?:rm|curl|wget|bash|sh|zsh|nc|ncat|python\d*|powershell|pwsh|cmd|node|perl|ruby|php|awk|xargs|sh|base64)\b"
            r"|(?:^|\n)\s*(?:curl|wget|bash|sh|zsh|nc|ncat)\s+(?:https?://|-c\b|-e\b|/dev/tcp\b)"
            r"|(?:^|\s)\d*>>?\s*(?:/etc/|/tmp/|/var/|~[/\\]|\.ssh[/\\]|\.bashrc|\.profile|\.zshrc)"
            r"|powershell(?:\.exe)?\s+[^\n]*-enc(?:odedcommand)?\b",
            re.IGNORECASE,
        ),
    ),
)

_SEP_COLLAPSE = re.compile(r"/+")
_DOT_SEGMENT = re.compile(r"/(?:\./)+")


def _unquote_stable(value: str, *, max_rounds: int = 8) -> tuple[str, bool]:
    cur = value
    for _ in range(max_rounds):
        nxt = unquote(cur)
        if nxt == cur:
            return (cur, False)
        cur = nxt
    return (cur, unquote(cur) != cur)


def _normalize_path_surface(value: str) -> str:
    path_norm = value.replace("\\", "/")
    path_norm = _SEP_COLLAPSE.sub("/", path_norm)
    return _DOT_SEGMENT.sub("/", path_norm)


def _arg_surfaces(leaf: str, decoded: str) -> tuple[str, ...]:
    nfkc = unicodedata.normalize("NFKC", decoded)
    cleaned = strip_invisible(nfkc)
    folded = fold_homoglyphs(cleaned)
    path_norm = _normalize_path_surface(cleaned)
    folded_path_norm = _normalize_path_surface(folded)
    surfaces: list[str] = []
    for candidate in (leaf, decoded, cleaned, folded, path_norm, folded_path_norm):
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
            decoded, still_encoded = _unquote_stable(leaf)
            if still_encoded:
                matched.add("excessive_encoding_obfuscation")
            if contains_bidi_override(leaf) or contains_bidi_override(decoded):
                matched.add("bidi_override")
            for text in _arg_surfaces(leaf, decoded):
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
