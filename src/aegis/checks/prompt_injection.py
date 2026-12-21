"""PromptInjectionCheck — jailbreak / instruction-override detection.

Scans ``scan_text``, URL-decoded ``target``, and structured ``args`` leaves over
``normalize_text`` (NFKC + zero-width/bidi/variation-selector/filler removal +
homoglyph/diacritic folding + lowercase + collapsed whitespace), plus reversed
Trojan-Source RLO surfaces when bidi override controls are present.
"""

from __future__ import annotations

from collections.abc import Iterable

from ..action import iter_values, scan_targets
from ..check import Context
from ..patterns import (
    DE_SPACED_PROMPT_INJECTION,
    PROMPT_INJECTION,
    Pack,
    contains_bidi_override,
    normalize_text,
    search_pack,
)
from ..types import AgentAction, Check, Reason, Severity

__all__ = ["PromptInjectionCheck"]


class PromptInjectionCheck(Check):
    id = "prompt_injection"
    default_severity = Severity.HIGH

    def __init__(
        self,
        pack: Pack | None = None,
        *,
        severity: Severity | None = None,
        de_spaced: bool = True,
    ) -> None:
        self.pack = pack if pack is not None else PROMPT_INJECTION
        self.default_severity = severity or Severity.HIGH
        self.de_spaced = de_spaced

    def _scan_surface(self, raw: str) -> list[tuple[str, int, int]]:
        candidates = [normalize_text(raw)]
        if contains_bidi_override(raw):
            rev = normalize_text(raw[::-1])
            if rev and rev not in candidates:
                candidates.append(rev)

        hits: list[tuple[str, int, int]] = []
        for normalized in candidates:
            if not normalized:
                continue
            hits.extend(search_pack(self.pack, normalized))
            if self.de_spaced:
                despaced = normalized.replace(" ", "")
                hits.extend(search_pack(DE_SPACED_PROMPT_INJECTION, despaced))
        return hits

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        hits: list[tuple[str, int, int]] = []
        for _, surface in scan_targets(action):
            hits.extend(self._scan_surface(surface))
        for leaf in iter_values(action.args):
            hits.extend(self._scan_surface(leaf))

        if not hits:
            return ()
        labels = sorted({label for label, _, _ in hits})
        return (
            Reason(
                check_id=self.id,
                severity=self.default_severity,
                message=f"prompt-injection signals: {', '.join(labels)}",
                evidence={"labels": labels, "count": len(hits)},
            ),
        )
