"""Redaction helpers: key-name redaction, span scrubbing, and deep audit scrubbing.

Pure. Used both before persisting receipts (so secrets and PII never hit the
audit log or receipt digest) and for output hygiene (scrub flagged spans from
model output / tool results).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import unquote

from .patterns import (
    PII,
    SECRET_EGRESS,
    fold_homoglyphs,
    luhn_valid,
    normalize_identifier,
    search_pack,
    strip_invisible,
)

__all__ = [
    "DEFAULT_SECRET_KEYS",
    "redact_mapping",
    "apply_spans",
    "redact_text",
    "scrub_sensitive_text",
    "contains_unredacted_sensitive",
    "redact_for_audit",
]

# KEY names whose VALUE should be scrubbed when present. Configurable per Guard.
DEFAULT_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "authorization",
        "auth",
        "private_key",
        "client_secret",
        "session",
        "cookie",
        "credential",
        "credentials",
    }
)

_MASK = "[REDACTED]"
# Only bare entropy blobs (git SHAs / base64 images) are exempt from automatic
# audit scrubbing; explicit secret prefixes like ``generic_secret`` (``sk-...``)
# MUST still be scrubbed from persisted audit envelopes.
_AUDIT_EXEMPT_HEURISTICS: frozenset[str] = frozenset({"high_entropy_hex", "base64_blob"})
_PEM_ENVELOPE_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*",
    re.IGNORECASE,
)
_ASSIGNED_SECRET_VALUE_RE = re.compile(
    r"\b(?:private[\s_-]?key|secret[\s_-]?key|api[\s_-]?key|access[\s_-]?token"
    r"|client[\s_-]?secret|password|passwd|recovery\s+(?:phrase|code|key)|backup\s+codes?)"
    r"\b\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\r\n,;]+)",
    re.IGNORECASE,
)


def _unquote_bounded(value: str, *, max_rounds: int = 6) -> str:
    cur = value
    for _ in range(max_rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _key_is_secret(key: str, markers: Iterable[str]) -> bool:
    canonical, _ = normalize_identifier(key)
    low = canonical.lower()
    raw_low = key.lower()
    return any(m in low or m in raw_low for m in markers)


def redact_mapping(obj: Any, markers: Iterable[str] = DEFAULT_SECRET_KEYS) -> Any:
    """Recursively replace a VALUE whenever its KEY matches a secret marker.

    Returns a new structure; never mutates the input.
    """
    marker_set = tuple(markers)
    if isinstance(obj, Mapping):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and _key_is_secret(k, marker_set):
                out[k] = _MASK
            else:
                out[k] = redact_mapping(v, marker_set)
        return out
    if isinstance(obj, list):
        return [redact_mapping(v, marker_set) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_mapping(v, marker_set) for v in obj)
    return obj


def apply_spans(text: str, spans: Iterable[tuple[int, int]], *, keep: int = 4) -> str:
    """Scrub matched ``[start, end)`` spans from text, head...tail style.

    Overlapping/unsorted spans are merged. Each scrubbed span keeps up to
    ``keep`` leading chars then masks the rest, so receipts stay legible without
    leaking the secret body.
    """
    norm = sorted(
        (max(0, int(s)), min(len(text), int(e))) for s, e in spans if int(e) > int(s)
    )
    if not norm:
        return text
    merged: list[list[int]] = []
    for s, e in norm:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])

    out: list[str] = []
    cursor = 0
    for s, e in merged:
        out.append(text[cursor:s])
        chunk = text[s:e]
        head = chunk[:keep]
        out.append(f"{head}{_MASK}" if head else _MASK)
        cursor = e
    out.append(text[cursor:])
    return "".join(out)


def redact_text(text: str, fragments: Iterable[str]) -> str:
    """Replace each literal fragment occurrence in text with a mask."""
    ordered = sorted({f for f in fragments if f}, key=len, reverse=True)
    for frag in ordered:
        text = text.replace(frag, _MASK)
    return text


def _structured_sensitive_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _PEM_ENVELOPE_RE.finditer(text):
        spans.append((m.start(), m.end()))
    for m in _ASSIGNED_SECRET_VALUE_RE.finditer(text):
        spans.append((m.start(), m.end()))
    for label, start, end in search_pack(SECRET_EGRESS, text):
        if label in _AUDIT_EXEMPT_HEURISTICS:
            continue
        spans.append((start, end))
    for label, start, end in search_pack(PII, text):
        if label == "credit_card" and not luhn_valid(text[start:end]):
            continue
        spans.append((start, end))
    return spans


def _sensitive_variants(text: str) -> tuple[str, ...]:
    decoded = _unquote_bounded(text)
    stripped = strip_invisible(decoded)
    nfkc = unicodedata.normalize("NFKC", stripped)
    folded = fold_homoglyphs(nfkc)
    out: list[str] = []
    for cand in (text, decoded, strip_invisible(text), stripped, nfkc, folded):
        if cand and cand not in out:
            out.append(cand)
    return tuple(out)


def contains_unredacted_sensitive(obj: Any) -> bool:
    """Return True if ``obj`` still carries any structured secret or PII value."""
    if isinstance(obj, str):
        if not obj or obj == _MASK:
            return False
        return any(bool(_structured_sensitive_spans(cand)) for cand in _sensitive_variants(obj))
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if isinstance(k, str) and _key_is_secret(k, DEFAULT_SECRET_KEYS) and v != _MASK:
                return True
            if contains_unredacted_sensitive(v):
                return True
        return False
    if isinstance(obj, (list, tuple, set)):
        return any(contains_unredacted_sensitive(v) for v in obj)
    return False


def scrub_sensitive_text(text: str, fragments: Iterable[str] = ()) -> str:
    """Completely mask explicit redaction fragments plus structured secrets/PII."""
    if not text:
        return text
    out = _PEM_ENVELOPE_RE.sub(_MASK, text)
    out = _ASSIGNED_SECRET_VALUE_RE.sub(_MASK, out)
    out = redact_text(out, fragments)
    spans = _structured_sensitive_spans(out)
    if spans:
        out = apply_spans(out, spans, keep=0)
    if contains_unredacted_sensitive(out):
        cleaned = unicodedata.normalize("NFKC", strip_invisible(_unquote_bounded(out)))
        cleaned = _PEM_ENVELOPE_RE.sub(_MASK, cleaned)
        cleaned = _ASSIGNED_SECRET_VALUE_RE.sub(_MASK, cleaned)
        cleaned = redact_text(cleaned, fragments)
        c_spans = _structured_sensitive_spans(cleaned)
        candidate = apply_spans(cleaned, c_spans, keep=0) if c_spans else _MASK
        out = _MASK if contains_unredacted_sensitive(candidate) else candidate
    return out


def redact_for_audit(
    obj: Any,
    *,
    markers: Iterable[str] = DEFAULT_SECRET_KEYS,
    fragments: Iterable[str] = (),
) -> Any:
    """Deep-redact secret key names, detected fragments, and structured secrets/PII."""
    marker_set = tuple(markers)
    frag_tuple = tuple(f for f in fragments if f)
    if isinstance(obj, str):
        return scrub_sensitive_text(obj, frag_tuple)
    if isinstance(obj, Mapping):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and _key_is_secret(k, marker_set):
                out[k] = _MASK
            else:
                out[k] = redact_for_audit(v, markers=marker_set, fragments=frag_tuple)
        return out
    if isinstance(obj, list):
        return [redact_for_audit(v, markers=marker_set, fragments=frag_tuple) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_for_audit(v, markers=marker_set, fragments=frag_tuple) for v in obj)
    return obj
