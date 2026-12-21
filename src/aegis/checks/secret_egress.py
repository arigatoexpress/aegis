"""SecretEgressCheck — credentials/keys in text, the outbound target, or args.

Scans raw surfaces first (preserving exact span offsets and literal redaction
fragments) and then invisible-stripped and NFKC-normalized surfaces so
zero-width, variation-selector, or fullwidth credential obfuscation still blocks.
Retains highest-severity findings per fragment so heuristic matches never shadow
structured CRITICAL detections.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable

from ..action import iter_values, scan_targets
from ..check import Context
from ..patterns import (
    HEURISTIC_SECRET_LABELS,
    SECRET_EGRESS,
    Pack,
    search_pack,
    strip_invisible,
)
from ..types import AgentAction, Check, Reason, Severity

__all__ = ["SecretEgressCheck"]


def _deobfuscated_variants(text: str) -> tuple[str, ...]:
    stripped = strip_invisible(text)
    nfkc = unicodedata.normalize("NFKC", stripped)
    out: list[str] = []
    for cand in (stripped, nfkc):
        if cand != text and cand not in out:
            out.append(cand)
    return tuple(out)


class SecretEgressCheck(Check):
    id = "secret_egress"
    default_severity = Severity.CRITICAL

    def __init__(
        self,
        pack: Pack | None = None,
        *,
        severity: Severity | None = None,
        heuristic_severity: Severity = Severity.MEDIUM,
    ) -> None:
        self.pack = pack if pack is not None else SECRET_EGRESS
        self.default_severity = severity or Severity.CRITICAL
        self.heuristic_severity = heuristic_severity

    def _severity_for(self, label: str) -> Severity:
        return (
            self.heuristic_severity
            if label in HEURISTIC_SECRET_LABELS
            else self.default_severity
        )

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        by_frag: dict[str, Reason] = {}

        def record(frag: str, reason: Reason) -> None:
            prev = by_frag.get(frag)
            if prev is None or reason.severity > prev.severity:
                by_frag[frag] = reason

        for source, text in scan_targets(action):
            for label, start, end in search_pack(self.pack, text):
                frag = text[start:end]
                record(
                    frag,
                    Reason(
                        check_id=self.id,
                        severity=self._severity_for(label),
                        message=f"secret pattern '{label}' in {source}",
                        evidence={"label": label, "source": source, "span": [start, end]},
                        redaction=frag,
                    ),
                )
            for obf_text in _deobfuscated_variants(text):
                for label, start, end in search_pack(self.pack, obf_text):
                    frag = obf_text[start:end]
                    record(
                        frag,
                        Reason(
                            check_id=self.id,
                            severity=self._severity_for(label),
                            message=f"obfuscated secret pattern '{label}' in {source}",
                            evidence={"label": label, "source": source, "obfuscated": True},
                            redaction=frag,
                        ),
                    )
        for value in iter_values(action.args):
            for candidate in (value, *_deobfuscated_variants(value)):
                for label, start, end in search_pack(self.pack, candidate):
                    frag = candidate[start:end]
                    record(
                        frag,
                        Reason(
                            check_id=self.id,
                            severity=self._severity_for(label),
                            message=f"secret pattern '{label}' in args",
                            evidence={"label": label, "source": "args"},
                            redaction=frag,
                        ),
                    )
        return list(by_frag.values())
