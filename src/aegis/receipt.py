"""Canonical JSON, deterministic ``receipt_sha256`` audit envelopes, and three-state verification.

``canonical_json`` + ``receipt_hash`` provide deterministic SHA-256 hashing.
``AuditEnvelope`` wraps a redacted decision subject + reasons with a deterministic
``receipt_sha256`` seal (and optional HMAC-SHA256 authentication tag) so zero raw
secrets or PII ever enter persisted audit logs. ``verify_audit_envelope`` enforces
three-state fail-closed verification (``OK`` / ``DEGRADED`` / ``UNKNOWN``) where
``UNKNOWN`` always refuses execution.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from .redaction import DEFAULT_SECRET_KEYS, contains_unredacted_sensitive, redact_for_audit

__all__ = [
    "AUDIT_ENVELOPE_VERSION",
    "ReceiptState",
    "ReceiptVerificationError",
    "AuditEnvelope",
    "ReceiptVerification",
    "canonical_json",
    "receipt_hash",
    "derive_nonce",
    "build_audit_envelope",
    "verify_audit_envelope",
    "require_verified_receipt",
]

AUDIT_ENVELOPE_VERSION = 1
_MAX_ENVELOPE_BYTES = 4 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_VERDICTS = frozenset({"ALLOW", "REVIEW", "BLOCK"})
_VALID_SEVERITIES = frozenset({"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
_VALID_MODES = frozenset({"enforce", "monitor"})
_VALID_KINDS = frozenset({"tool_call", "message", "model_output"})


class ReceiptState(StrEnum):
    """Three-state verification posture. ``UNKNOWN`` always refuses execution."""

    OK = "OK"
    DEGRADED = "DEGRADED"
    UNKNOWN = "UNKNOWN"


class ReceiptVerificationError(Exception):
    """Raised by ``require_verified_receipt`` when a receipt cannot authorize execution."""

    def __init__(self, verification: ReceiptVerification) -> None:
        self.verification = verification
        super().__init__(
            f"receipt verification refused execution "
            f"(state={verification.state.value}, reason={verification.reason_code}): "
            f"{verification.detail}"
        )


@dataclass(frozen=True)
class AuditEnvelope:
    """PII/secret-redacted deterministic audit receipt envelope."""

    schema_version: int
    receipt_id: str
    receipt_sha256: str
    generated_at: str
    policy_name: str
    policy_checks: tuple[str, ...]
    guard_mode: str
    verdict: str
    allowed: bool
    severity: str
    matched_checks: tuple[str, ...]
    redaction_count: int
    subject: Mapping[str, Any]
    reasons: tuple[Mapping[str, Any], ...]
    signature_hmac_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "allowed": self.allowed,
            "generated_at": self.generated_at,
            "guard_mode": self.guard_mode,
            "matched_checks": list(self.matched_checks),
            "policy_checks": list(self.policy_checks),
            "policy_name": self.policy_name,
            "reasons": [dict(r) for r in self.reasons],
            "receipt_id": self.receipt_id,
            "receipt_sha256": self.receipt_sha256,
            "redaction_count": self.redaction_count,
            "schema_version": self.schema_version,
            "severity": self.severity,
            "subject": dict(self.subject),
            "verdict": self.verdict,
        }
        if self.signature_hmac_sha256 is not None:
            out["signature_hmac_sha256"] = self.signature_hmac_sha256
        return out


@dataclass(frozen=True)
class ReceiptVerification:
    """Outcome of ``verify_audit_envelope``."""

    state: ReceiptState
    executable: bool
    reason_code: str
    detail: str
    receipt_sha256: str | None = None
    verdict: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "detail": self.detail,
            "executable": self.executable,
            "reason_code": self.reason_code,
            "receipt_sha256": self.receipt_sha256,
            "state": self.state.value,
            "verdict": self.verdict,
        }


def canonical_json(obj: Any) -> str:
    """Deterministic JSON: sorted keys, compact separators, str fallback."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def receipt_hash(obj: Any, *, prefix: str = "") -> str:
    """sha256 over the canonical JSON of ``obj``. Stable across runs/hosts."""
    digest = hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()
    return f"{prefix}{digest}" if prefix else digest


def derive_nonce(*parts: Any, length: int = 16) -> str:
    """Deterministic short idempotency key from arbitrary parts."""
    digest = hashlib.sha256(canonical_json(list(parts)).encode("utf-8")).hexdigest()
    return digest[: max(1, length)]


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _coerce_key_bytes(key: bytes | str) -> bytes:
    if isinstance(key, bytes):
        if not key:
            raise ValueError("signing_key must not be empty")
        return key
    if isinstance(key, str):
        raw = key.encode("utf-8")
        if not raw:
            raise ValueError("signing_key must not be empty")
        return raw
    raise TypeError("signing_key must be bytes or str")


def _compute_hmac_tag(signing_key: bytes | str, receipt_sha256: str) -> str:
    return hmac.new(
        _coerce_key_bytes(signing_key),
        receipt_sha256.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class _DuplicateKeyError(ValueError):
    """Raised when a JSON envelope contains duplicate keys."""


def _loads_strict_json(raw: str) -> Any:
    def reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise _DuplicateKeyError(f"Duplicate key in envelope JSON: {k!r}")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=reject_dups)


def _parse_utc_iso(raw: Any) -> datetime:
    if not isinstance(raw, str) or ("T" not in raw and "t" not in raw):
        raise ValueError("Timestamp must be an ISO-8601 UTC string")
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        raise ValueError("Timestamp must carry explicit UTC offset")
    return dt.astimezone(UTC)


def _redact_action_subject(
    action: Any,
    *,
    redact_keys: Iterable[str] = DEFAULT_SECRET_KEYS,
    fragments: Iterable[str] = (),
) -> dict[str, Any]:
    raw_subject = {
        "amount": str(action.amount) if action.amount is not None else None,
        "args": dict(action.args),
        "committing": bool(action.committing),
        "dry_run": bool(action.dry_run),
        "kind": str(action.kind),
        "name": str(action.name),
        "scan_text": str(action.scan_text),
        "target": str(action.target) if action.target is not None else None,
    }
    return redact_for_audit(raw_subject, markers=tuple(redact_keys), fragments=tuple(fragments))


def _envelope_hash_payload(
    *,
    schema_version: int,
    generated_at: str,
    policy_name: str,
    policy_checks: list[str],
    guard_mode: str,
    verdict: str,
    allowed: bool,
    severity: str,
    matched_checks: list[str],
    redaction_count: int,
    subject: Mapping[str, Any],
    reasons: list[Mapping[str, Any]],
) -> dict[str, Any]:
    return {
        "allowed": allowed,
        "generated_at": generated_at,
        "guard_mode": guard_mode,
        "matched_checks": matched_checks,
        "policy_checks": policy_checks,
        "policy_name": policy_name,
        "reasons": reasons,
        "redaction_count": redaction_count,
        "schema_version": schema_version,
        "severity": severity,
        "subject": dict(subject),
        "verdict": verdict,
    }


def build_audit_envelope(
    *,
    action: Any,
    verdict: str,
    allowed: bool,
    severity: str,
    reasons: Iterable[Any],
    matched_checks: Iterable[str],
    redactions: Iterable[str],
    generated_at: str,
    policy_name: str = "default",
    policy_checks: Iterable[str] = (),
    guard_mode: str = "enforce",
    redact_keys: Iterable[str] = DEFAULT_SECRET_KEYS,
    signing_key: bytes | str | None = None,
) -> AuditEnvelope:
    """Build a PII/secret-redacted deterministic ``AuditEnvelope``."""
    frag_tuple = tuple(dict.fromkeys(f for f in redactions if f))
    key_tuple = tuple(redact_keys)
    redacted_subject = _redact_action_subject(
        action,
        redact_keys=key_tuple,
        fragments=frag_tuple,
    )

    redacted_reasons: list[dict[str, Any]] = []
    for r in reasons:
        sev_name = r.severity.name if hasattr(r.severity, "name") else str(r.severity)
        redacted_reasons.append(
            {
                "check_id": str(r.check_id),
                "message": redact_for_audit(
                    str(r.message),
                    markers=key_tuple,
                    fragments=frag_tuple,
                ),
                "severity": sev_name,
            }
        )

    policy_checks_list = [str(c) for c in policy_checks]
    matched_list = [str(c) for c in matched_checks]
    payload = _envelope_hash_payload(
        schema_version=AUDIT_ENVELOPE_VERSION,
        generated_at=generated_at,
        policy_name=str(policy_name),
        policy_checks=policy_checks_list,
        guard_mode=str(guard_mode),
        verdict=str(verdict),
        allowed=bool(allowed),
        severity=str(severity),
        matched_checks=matched_list,
        redaction_count=len(frag_tuple),
        subject=redacted_subject,
        reasons=redacted_reasons,
    )
    sha256_hex = receipt_hash(payload)
    rid = derive_nonce(sha256_hex, generated_at)
    sig = _compute_hmac_tag(signing_key, sha256_hex) if signing_key is not None else None

    return AuditEnvelope(
        schema_version=AUDIT_ENVELOPE_VERSION,
        receipt_id=rid,
        receipt_sha256=sha256_hex,
        generated_at=generated_at,
        policy_name=str(policy_name),
        policy_checks=tuple(policy_checks_list),
        guard_mode=str(guard_mode),
        verdict=str(verdict),
        allowed=bool(allowed),
        severity=str(severity),
        matched_checks=tuple(matched_list),
        redaction_count=len(frag_tuple),
        subject=redacted_subject,
        reasons=tuple(redacted_reasons),
        signature_hmac_sha256=sig,
    )


def _verify_audit_envelope_inner(
    envelope: AuditEnvelope | Mapping[str, Any] | str,
    *,
    allow_review: bool,
    max_age_seconds: float | None,
    now_utc: datetime | str | None,
    max_future_skew_seconds: float,
    signing_key: bytes | str | None,
    expected_action: Any | None,
    expected_policy: str | None,
    consume_store: Any | None,
) -> ReceiptVerification:
    if isinstance(envelope, AuditEnvelope):
        data: Any = envelope.to_dict()
    elif isinstance(envelope, str):
        if not envelope.strip() or len(envelope) > _MAX_ENVELOPE_BYTES:
            return ReceiptVerification(
                state=ReceiptState.UNKNOWN,
                executable=False,
                reason_code="missing_or_malformed_envelope",
                detail="Envelope string is empty or exceeds maximum byte limit",
            )
        try:
            data = _loads_strict_json(envelope)
        except (_DuplicateKeyError, json.JSONDecodeError) as exc:
            return ReceiptVerification(
                state=ReceiptState.UNKNOWN,
                executable=False,
                reason_code="missing_or_malformed_envelope",
                detail=f"Malformed JSON envelope: {exc}",
            )
    elif isinstance(envelope, Mapping):
        data = dict(envelope)
    else:
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="missing_or_malformed_envelope",
            detail=f"Unsupported envelope type: {type(envelope).__name__}",
        )

    if not isinstance(data, Mapping):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="missing_or_malformed_envelope",
            detail="Decoded envelope must be a JSON object",
        )

    required_keys = {
        "schema_version",
        "receipt_id",
        "receipt_sha256",
        "generated_at",
        "policy_name",
        "policy_checks",
        "guard_mode",
        "verdict",
        "allowed",
        "severity",
        "matched_checks",
        "redaction_count",
        "subject",
        "reasons",
    }
    optional_keys = {"signature_hmac_sha256"}
    present_keys = set(data.keys())
    if not required_keys.issubset(present_keys) or not present_keys.issubset(
        required_keys | optional_keys
    ):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="invalid_envelope_schema",
            detail="Envelope keys do not match expected schema",
        )

    schema_version = data["schema_version"]
    receipt_id = data["receipt_id"]
    receipt_sha256 = data["receipt_sha256"]
    generated_at = data["generated_at"]
    policy_name = data["policy_name"]
    policy_checks = data["policy_checks"]
    guard_mode = data["guard_mode"]
    verdict = data["verdict"]
    allowed = data["allowed"]
    severity = data["severity"]
    matched_checks = data["matched_checks"]
    redaction_count = data["redaction_count"]
    subject = data["subject"]
    reasons = data["reasons"]
    sig_hmac = data.get("signature_hmac_sha256")

    if (
        not _is_strict_int(schema_version)
        or schema_version != AUDIT_ENVELOPE_VERSION
        or not isinstance(receipt_id, str)
        or not receipt_id
        or not isinstance(receipt_sha256, str)
        or not _SHA256_RE.match(receipt_sha256)
        or (sig_hmac is not None and (not isinstance(sig_hmac, str) or not _SHA256_RE.match(sig_hmac)))
        or not isinstance(policy_name, str)
        or not isinstance(policy_checks, list)
        or not all(isinstance(c, str) for c in policy_checks)
        or not isinstance(guard_mode, str)
        or guard_mode not in _VALID_MODES
        or not isinstance(verdict, str)
        or verdict not in _VALID_VERDICTS
        or not isinstance(allowed, bool)
        or not isinstance(severity, str)
        or severity not in _VALID_SEVERITIES
        or not isinstance(matched_checks, list)
        or not all(isinstance(c, str) for c in matched_checks)
        or not _is_strict_int(redaction_count)
        or redaction_count < 0
        or not isinstance(subject, Mapping)
        or not isinstance(reasons, list)
    ):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="invalid_envelope_schema",
            detail="Invalid envelope field types or enum values",
        )

    expected_subject_keys = {
        "amount",
        "args",
        "committing",
        "dry_run",
        "kind",
        "name",
        "scan_text",
        "target",
    }
    if (
        set(subject.keys()) != expected_subject_keys
        or subject["kind"] not in _VALID_KINDS
        or not isinstance(subject["name"], str)
        or not isinstance(subject["scan_text"], str)
        or (subject["target"] is not None and not isinstance(subject["target"], str))
        or (subject["amount"] is not None and not isinstance(subject["amount"], str))
        or not isinstance(subject["committing"], bool)
        or not isinstance(subject["dry_run"], bool)
        or not isinstance(subject["args"], Mapping)
    ):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="invalid_envelope_schema",
            detail="Invalid subject structure in audit envelope",
        )

    normalized_reasons: list[Mapping[str, Any]] = []
    for item in reasons:
        if (
            not isinstance(item, Mapping)
            or set(item.keys()) != {"check_id", "message", "severity"}
            or not isinstance(item["check_id"], str)
            or not isinstance(item["message"], str)
            or item["severity"] not in _VALID_SEVERITIES
        ):
            return ReceiptVerification(
                state=ReceiptState.UNKNOWN,
                executable=False,
                reason_code="invalid_envelope_schema",
                detail="Invalid reason entry in audit envelope",
            )
        normalized_reasons.append(dict(item))

    if allowed != (verdict != "BLOCK"):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="inconsistent_verdict",
            detail=f"allowed={allowed} contradicts verdict={verdict!r}",
        )

    try:
        gen_dt = _parse_utc_iso(generated_at)
        if now_utc is None:
            ref_dt = datetime.now(UTC)
        elif isinstance(now_utc, datetime):
            if now_utc.tzinfo is None:
                raise ValueError("now_utc datetime must be timezone-aware")
            ref_dt = now_utc.astimezone(UTC)
        else:
            ref_dt = _parse_utc_iso(now_utc)
    except ValueError as exc:
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="invalid_timestamp",
            detail=str(exc),
        )

    if (gen_dt - ref_dt).total_seconds() > max_future_skew_seconds:
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="invalid_timestamp",
            detail="Envelope generated_at is skewed into the future",
        )

    payload = _envelope_hash_payload(
        schema_version=schema_version,
        generated_at=generated_at,
        policy_name=policy_name,
        policy_checks=policy_checks,
        guard_mode=guard_mode,
        verdict=verdict,
        allowed=allowed,
        severity=severity,
        matched_checks=matched_checks,
        redaction_count=redaction_count,
        subject=subject,
        reasons=normalized_reasons,
    )
    expected_sha256 = receipt_hash(payload)
    if not hmac.compare_digest(receipt_sha256, expected_sha256):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="hash_mismatch",
            detail="receipt_sha256 does not match canonical envelope payload",
        )

    expected_id = derive_nonce(receipt_sha256, generated_at)
    if not hmac.compare_digest(receipt_id, expected_id):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="id_mismatch",
            detail="receipt_id does not match receipt_sha256 + generated_at",
        )

    if signing_key is not None:
        expected_hmac = _compute_hmac_tag(signing_key, receipt_sha256)
        if sig_hmac is None or not hmac.compare_digest(sig_hmac, expected_hmac):
            return ReceiptVerification(
                state=ReceiptState.UNKNOWN,
                executable=False,
                reason_code="invalid_or_missing_signature",
                detail="HMAC-SHA256 receipt signature missing or invalid",
            )
    elif sig_hmac is not None:
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="verification_key_required",
            detail="Signed envelope requires signing_key for verification",
        )

    if expected_policy is not None and policy_name != expected_policy:
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="policy_mismatch",
            detail=f"Envelope policy {policy_name!r} != expected {expected_policy!r}",
        )

    if expected_action is not None:
        exp_subject = _redact_action_subject(expected_action)
        if canonical_json(dict(subject)) != canonical_json(exp_subject):
            return ReceiptVerification(
                state=ReceiptState.UNKNOWN,
                executable=False,
                reason_code="action_mismatch",
                detail="Envelope subject does not match expected_action",
            )

    if contains_unredacted_sensitive(subject) or contains_unredacted_sensitive(normalized_reasons):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="unredacted_sensitive_data",
            detail="Unredacted structured secret or PII detected inside envelope",
        )

    if guard_mode == "monitor":
        return ReceiptVerification(
            state=ReceiptState.DEGRADED,
            executable=False,
            reason_code="monitor_mode_envelope",
            detail="Envelope was produced in non-enforcing monitor mode",
            receipt_sha256=receipt_sha256,
            verdict=verdict,
        )

    if max_age_seconds is not None and (ref_dt - gen_dt).total_seconds() > max_age_seconds:
        return ReceiptVerification(
            state=ReceiptState.DEGRADED,
            executable=False,
            reason_code="expired_receipt",
            detail=f"Receipt age exceeds max_age_seconds ({max_age_seconds}s)",
            receipt_sha256=receipt_sha256,
            verdict=verdict,
        )

    if verdict == "REVIEW":
        if allow_review and consume_store is not None:
            if not consume_store.add_once("receipt_consume", receipt_id):
                return ReceiptVerification(
                    state=ReceiptState.UNKNOWN,
                    executable=False,
                    reason_code="replayed_receipt",
                    detail=f"Receipt {receipt_id} was already consumed",
                )
        return ReceiptVerification(
            state=ReceiptState.DEGRADED,
            executable=bool(allow_review),
            reason_code="review_required",
            detail="Decision requires human review approval",
            receipt_sha256=receipt_sha256,
            verdict=verdict,
        )

    if verdict == "BLOCK":
        return ReceiptVerification(
            state=ReceiptState.OK,
            executable=False,
            reason_code="ok",
            detail="Authentic receipt records a BLOCK verdict (execution refused)",
            receipt_sha256=receipt_sha256,
            verdict=verdict,
        )

    if consume_store is not None and not consume_store.add_once("receipt_consume", receipt_id):
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="replayed_receipt",
            detail=f"Receipt {receipt_id} was already consumed",
        )

    return ReceiptVerification(
        state=ReceiptState.OK,
        executable=True,
        reason_code="ok",
        detail="Authentic enforce-mode ALLOW receipt verified",
        receipt_sha256=receipt_sha256,
        verdict=verdict,
    )


def verify_audit_envelope(
    envelope: AuditEnvelope | Mapping[str, Any] | str,
    *,
    allow_review: bool = False,
    max_age_seconds: float | None = None,
    now_utc: datetime | str | None = None,
    max_future_skew_seconds: float = 300.0,
    signing_key: bytes | str | None = None,
    expected_action: Any | None = None,
    expected_policy: str | None = None,
    consume_store: Any | None = None,
) -> ReceiptVerification:
    """Fail-closed three-state receipt verifier (``OK`` / ``DEGRADED`` / ``UNKNOWN``).

    ``UNKNOWN`` always sets ``executable=False``. Any unexpected recursion, type,
    or canonicalization failure also degrades safely to ``UNKNOWN``.
    """
    try:
        return _verify_audit_envelope_inner(
            envelope,
            allow_review=allow_review,
            max_age_seconds=max_age_seconds,
            now_utc=now_utc,
            max_future_skew_seconds=max_future_skew_seconds,
            signing_key=signing_key,
            expected_action=expected_action,
            expected_policy=expected_policy,
            consume_store=consume_store,
        )
    except (RecursionError, TypeError, ValueError, OverflowError) as exc:
        return ReceiptVerification(
            state=ReceiptState.UNKNOWN,
            executable=False,
            reason_code="malformed_envelope_exception",
            detail=f"Envelope verification failed closed on {type(exc).__name__}: {exc}",
        )


def require_verified_receipt(
    envelope: AuditEnvelope | Mapping[str, Any] | str,
    *,
    allow_review: bool = False,
    max_age_seconds: float | None = None,
    now_utc: datetime | str | None = None,
    signing_key: bytes | str | None = None,
    expected_action: Any | None = None,
    expected_policy: str | None = None,
    consume_store: Any | None = None,
) -> dict[str, Any]:
    """Fail-closed execution gate: return verified envelope dict or raise."""
    result = verify_audit_envelope(
        envelope,
        allow_review=allow_review,
        max_age_seconds=max_age_seconds,
        now_utc=now_utc,
        signing_key=signing_key,
        expected_action=expected_action,
        expected_policy=expected_policy,
        consume_store=consume_store,
    )
    if not result.executable:
        raise ReceiptVerificationError(result)
    if isinstance(envelope, AuditEnvelope):
        return envelope.to_dict()
    if isinstance(envelope, str):
        return dict(_loads_strict_json(envelope))
    return dict(envelope)
