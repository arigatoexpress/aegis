"""PiiCheck — email / phone / SSN / credit-card (Luhn) detection.

Scans raw, invisible-stripped, and NFKC-normalized surfaces across ``scan_text``,
``target``, and nested ``args`` leaves. Credit-card matches are Luhn-validated.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable

from ..action import iter_values, scan_targets
from ..check import Context
from ..patterns import PII, Pack, luhn_valid, search_pack, strip_invisible
from ..types import AgentAction, Check, Reason, Severity

__all__ = ["PiiCheck"]


class PiiCheck(Check):
    id = "pii"
    default_severity = Severity.HIGH

    def __init__(self, pack: Pack | None = None, *, severity: Severity | None = None) -> None:
        self.pack = pack if pack is not None else PII
        self.default_severity = severity or Severity.HIGH

    def _scan(self, text: str, source: str) -> list[Reason]:
        out: list[Reason] = []
        variants = [text]
        stripped = strip_invisible(text)
        nfkc = unicodedata.normalize("NFKC", stripped)
        for cand in (stripped, nfkc):
            if cand != text and cand not in variants:
                variants.append(cand)
        for candidate in variants:
            for label, start, end in search_pack(self.pack, candidate):
                frag = candidate[start:end]
                if label == "credit_card" and not luhn_valid(frag):
                    continue
                out.append(
                    Reason(
                        check_id=self.id,
                        severity=self.default_severity,
                        message=f"PII '{label}' in {source}",
                        evidence={"label": label, "source": source},
                        redaction=frag,
                    )
                )
        return out

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        reasons: list[Reason] = []
        seen: set[str] = set()
        for source, text in scan_targets(action):
            for r in self._scan(text, source):
                if r.redaction in seen:
                    continue
                if r.redaction is not None:
                    seen.add(r.redaction)
                reasons.append(r)
        for value in iter_values(action.args):
            for r in self._scan(value, "args"):
                if r.redaction in seen:
                    continue
                if r.redaction is not None:
                    seen.add(r.redaction)
                reasons.append(r)
        return reasons
