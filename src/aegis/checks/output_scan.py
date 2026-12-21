"""OutputScanCheck — never echo sensitive content back.

Runs the secret + pii + injection packs over MODEL OUTPUT / tool-result text
(``kind == 'model_output'``) across raw, invisible-stripped, and NFKC-normalized
surfaces while preserving maximum severity per matched fragment.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable

from ..action import scan_targets
from ..check import Context
from ..patterns import (
    HEURISTIC_SECRET_LABELS,
    PII,
    PROMPT_INJECTION,
    SECRET_EGRESS,
    Pack,
    contains_bidi_override,
    luhn_valid,
    normalize_text,
    search_pack,
    strip_invisible,
)
from ..types import AgentAction, Check, Reason, Severity

__all__ = ["OutputScanCheck"]


class OutputScanCheck(Check):
    id = "output_scan"
    default_severity = Severity.HIGH

    def __init__(
        self,
        *,
        secret_pack: Pack | None = None,
        pii_pack: Pack | None = None,
        injection_pack: Pack | None = None,
        only_model_output: bool = True,
        secret_severity: Severity = Severity.CRITICAL,
        heuristic_secret_severity: Severity = Severity.MEDIUM,
    ) -> None:
        self.secret_pack = secret_pack if secret_pack is not None else SECRET_EGRESS
        self.pii_pack = pii_pack if pii_pack is not None else PII
        self.injection_pack = injection_pack if injection_pack is not None else PROMPT_INJECTION
        self.only_model_output = only_model_output
        self.secret_severity = secret_severity
        self.heuristic_secret_severity = heuristic_secret_severity

    def evaluate(self, action: AgentAction, ctx: Context) -> Iterable[Reason]:
        if self.only_model_output and action.kind != "model_output":
            return ()
        by_frag: dict[str, Reason] = {}

        def emit(
            frag: str,
            label: str,
            span: tuple[int, int] | None,
            sev: Severity,
            kind: str,
            source: str,
        ) -> None:
            prev = by_frag.get(frag)
            if prev is not None and prev.severity >= sev:
                return
            ev: dict[str, object] = {"label": label, "kind": kind, "source": source}
            if span is not None:
                ev["span"] = list(span)
            else:
                ev["obfuscated"] = True
            by_frag[frag] = Reason(
                check_id=self.id,
                severity=sev,
                message=f"{kind} '{label}' echoed in {source}",
                evidence=ev,
                redaction=frag,
            )

        for source, text in scan_targets(action):
            stripped = strip_invisible(text)
            nfkc = unicodedata.normalize("NFKC", stripped)
            variants: list[tuple[str, bool]] = [(text, True)]
            for cand in (stripped, nfkc):
                if cand != text and all(cand != v for v, _ in variants):
                    variants.append((cand, False))
            for candidate, is_raw in variants:
                for label, s, e in search_pack(self.secret_pack, candidate):
                    sev = (
                        self.heuristic_secret_severity
                        if label in HEURISTIC_SECRET_LABELS
                        else self.secret_severity
                    )
                    emit(
                        candidate[s:e],
                        label,
                        (s, e) if is_raw else None,
                        sev,
                        "secret",
                        source,
                    )
                for label, s, e in search_pack(self.pii_pack, candidate):
                    if label == "credit_card" and not luhn_valid(candidate[s:e]):
                        continue
                    emit(
                        candidate[s:e],
                        label,
                        (s, e) if is_raw else None,
                        Severity.HIGH,
                        "pii",
                        source,
                    )

        norms = [normalize_text(action.scan_text)]
        if contains_bidi_override(action.scan_text):
            rev = normalize_text(action.scan_text[::-1])
            if rev and rev not in norms:
                norms.append(rev)
        for norm in norms:
            for label, s, e in search_pack(self.injection_pack, norm):
                emit(norm[s:e], label, None, Severity.MEDIUM, "injection", "text")
        return list(by_frag.values())
