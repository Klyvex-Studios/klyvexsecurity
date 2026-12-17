# SPDX-License-Identifier: MPL-2.0
"""Passive, strictly defensive Back to Sender analysis layer for Klyvex Shield.

This module consumes normalized Klyvex Runtime Events (``specification/event.schema.json``)
and Klyvex Incidents (``specification/incident.schema.json``) to perform local,
deterministic defensive analysis:

1. Tamper-evident evidence preservation with deep secret/PII redaction and hard memory caps.
2. Chronological incident timeline reconstruction with operational phase labels.
3. Pseudonymous related-activity clustering (never real-world attribution).
4. Observable defensive behavioral indicator derivation (confirmed facts vs. heuristics).
5. Sanitized deterministic JSON and Markdown case report generation.
6. Strictly offline, opt-in dry-run replay planning for authorized local/staging testing.

EXPLICIT SECURITY NON-GOAL:
This module NEVER performs live network calls, external scanning, probing,
exploitation, or retaliation against any apparent source.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import ipaddress
import json
import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

SCHEMA_VERSION = "0.1.0"
ANALYSIS_SCHEMA_VERSION = "0.1.0"

MAX_EVENTS = 10_000
MAX_INCIDENTS = 1_000
MAX_REPLAY_STEPS = 1_000
MAX_METADATA_DEPTH = 8
MAX_STRING_LENGTH = 4_096
DEFAULT_CLUSTER_WINDOW_SECONDS = 300
MAX_CLUSTER_WINDOW_SECONDS = 86_400
SESSION_ROTATION_GRACE_SECONDS = 60

PASSIVE_DISCLAIMER = (
    "Defensive passive analysis only; no external scanning, probing, "
    "or retaliation performed."
)
PSEUDONYMOUS_ATTRIBUTION_NOTE = (
    "Activity clusters represent pseudonymous behavioral groupings derived "
    "from recorded application telemetry; they do not establish real-world "
    "individual or organizational attribution."
)
REPLAY_DISCLAIMER = (
    "Offline dry-run replay plan only; no live network requests were executed. "
    "Intended strictly for regression testing against an authorized user-owned "
    "local or staging Shield Runtime environment."
)

VALID_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "auth.login_success",
        "auth.login_failure",
        "auth.password_reset",
        "authorization.denied",
        "request.observed",
        "request.malformed",
        "session.created",
        "session.rotated",
        "session.invalidated",
        "admin.auth_success",
        "admin.auth_failure",
        "admin.action",
    }
)
VALID_OUTCOMES: frozenset[str | None] = frozenset(
    {"success", "failure", "denied", "unknown", None}
)
VALID_INCIDENT_STATUSES: frozenset[str] = frozenset(
    {"open", "investigating", "resolved", "closed"}
)
VALID_CONFIDENCES: frozenset[str] = frozenset(
    {"confirmed", "likely", "possible", "requires_review"}
)
VALID_RISK_BANDS: tuple[str, ...] = (
    "informational",
    "low",
    "medium",
    "high",
    "critical",
)
_RISK_BAND_RANK: dict[str, int] = {
    band: idx for idx, band in enumerate(VALID_RISK_BANDS)
}

VALID_PHASES: tuple[str, ...] = (
    "reconnaissance_or_malformed",
    "authentication_pressure",
    "authorization_probing",
    "session_anomaly",
    "administrative_targeting",
    "incident_recorded",
)

EVENT_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "event_id",
        "event_version",
        "event_type",
        "occurred_at",
        "application_id",
        "features",
    }
)
EVENT_ALLOWED_FIELDS: frozenset[str] = EVENT_REQUIRED_FIELDS | frozenset(
    {
        "source_key",
        "account_key",
        "session_key",
        "route",
        "method",
        "status_class",
        "outcome",
        "metadata",
    }
)

INCIDENT_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "incident_id",
        "application_id",
        "title",
        "status",
        "classification",
        "confidence",
        "risk",
        "evidence_refs",
        "timeline",
        "created_at",
        "updated_at",
    }
)
INCIDENT_ALLOWED_FIELDS: frozenset[str] = INCIDENT_REQUIRED_FIELDS | frozenset(
    {"rule_ids", "recommended_actions", "metadata"}
)

RISK_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {"schema_version", "score", "band", "contributions", "calculated_at"}
)
RISK_ALLOWED_FIELDS: frozenset[str] = RISK_REQUIRED_FIELDS | frozenset(
    {"model_version"}
)
CONTRIBUTION_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {"rule_id", "rule_version", "value", "reason"}
)
CONTRIBUTION_ALLOWED_FIELDS: frozenset[str] = CONTRIBUTION_REQUIRED_FIELDS | frozenset(
    {"evidence_refs"}
)
TIMELINE_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {"occurred_at", "type", "summary"}
)
TIMELINE_ALLOWED_FIELDS: frozenset[str] = TIMELINE_REQUIRED_FIELDS | frozenset(
    {"event_ref"}
)

_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_STATUS_CLASS_RE = re.compile(r"^[1-5]xx$")
_RULE_ID_RE = re.compile(r"^KLY-[A-Z0-9]+-[0-9]{3}$")
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(?:bearer|basic|digest)\s+[A-Za-z0-9._~+/=-]{6,}"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?im)\b(?:set-cookie|cookie)\s*:\s*[^\r\n]+"
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_KNOWN_API_KEY_RE = re.compile(
    r"\b(?:"
    r"sk_(?:live|test)_[A-Za-z0-9]{10,}|"
    r"pk_(?:live|test)_[A-Za-z0-9]{10,}|"
    r"gh[pousr]_[A-Za-z0-9]{16,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{20,}|"
    r"xox[baprs]-[0-9A-Za-z-]{10,}"
    r")\b"
)
_INLINE_SECRET_KV_RE = re.compile(
    r"(?i)\b(?P<key>"
    r"password|passwd|pwd|passphrase|"
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|csrf[_-]?token|auth[_-]?token|token|"
    r"client[_-]?secret|signing[_-]?secret|webhook[_-]?secret|session[_-]?secret|secret|"
    r"set[_-]?cookie|cookie|cookies|phpsessid|jsessionid|session[_-]?id|connect\.sid|"
    r"proxy[_-]?authorization|authorization|"
    r"x[_-]?api[_-]?key|api[_-]?key|apikey|"
    r"private[_-]?key|privatekey|ssh[_-]?key"
    r")\s*(?P<sep>[:=])\s*(?:\"[^\"]*\"|'[^']*'|[^\s;,&\"']+)"
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_IPV4_RE = re.compile(
    r"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![0-9.])"
)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:"
    r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r")(?![A-Za-z0-9:])"
)

# Exact normalized sensitive key names (lowercased, hyphens/spaces converted to underscores).
_SENSITIVE_KEY_EXACT: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "session_token",
        "csrf_token",
        "auth_token",
        "jwt",
        "secret",
        "client_secret",
        "signing_secret",
        "webhook_secret",
        "session_secret",
        "cookie",
        "cookies",
        "set_cookie",
        "session_id",
        "sessionid",
        "phpsessid",
        "jsessionid",
        "connect_sid",
        "authorization",
        "auth_header",
        "proxy_authorization",
        "api_key",
        "apikey",
        "x_api_key",
        "x_auth_token",
        "private_key",
        "privatekey",
        "ssh_key",
        "pem",
        "secret_key",
        "signing_key",
        "encryption_key",
        "master_key",
        "access_key",
        "credential",
        "credentials",
        "bearer",
        "raw_ip",
        "client_ip",
        "source_ip",
        "remote_addr",
        "remote_ip",
        "x_forwarded_for",
        "email",
        "user_email",
        "account_email",
        "raw_body",
        "request_body",
    }
)
# Substrings in normalized key names that indicate sensitive payloads while never
# colliding with Klyvex pseudonymous correlation keys (source_key/account_key/session_key).
_SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "private_key",
    "privatekey",
    "ssh_key",
    "credential",
    "phpsessid",
    "jsessionid",
    "raw_ip",
    "client_ip",
    "source_ip",
    "remote_addr",
    "email",
    "raw_body",
    "request_body",
)
_SAFE_CORRELATION_KEY_NAMES: frozenset[str] = frozenset(
    {
        "source_key",
        "account_key",
        "session_key",
        "correlation_key",
        "event_id",
        "incident_id",
        "application_id",
        "rule_id",
        "event_ref",
        "evidence_refs",
    }
)
_REDACTED_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "[REDACTED]",
        "[REDACTED_IP]",
        "[REDACTED_EMAIL]",
        "[REDACTED_AUTH]",
        "[REDACTED_TOKEN]",
        "[REDACTED_API_KEY]",
        "[REDACTED_PRIVATE_KEY]",
        "[REDACTED_DEPTH_LIMIT]",
    }
)

_ALLOWED_LOCAL_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".lan",
    ".home.arpa",
    ".test",
)


def _is_finite_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _parse_rfc3339(value: object, field_name: str) -> tuple[datetime, str]:
    """Parse an RFC3339 timestamp with explicit timezone and normalize to UTC Z."""
    if not isinstance(value, str) or not _RFC3339_RE.match(value):
        raise ValueError(f"{field_name} must be a valid RFC3339 date-time string.")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid RFC3339 date-time: {exc}") from exc
    if dt.tzinfo is None:
        raise ValueError(f"{field_name} must include an explicit timezone offset.")
    utc_dt = dt.astimezone(timezone.utc)
    if utc_dt.microsecond:
        formatted = utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0") + "Z"
    else:
        formatted = utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return utc_dt, formatted


def _utc_now_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_canonical(payload: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _is_sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[\s.-]+", "_", key.strip().lower())
    if normalized in _SAFE_CORRELATION_KEY_NAMES:
        return False
    if normalized in _SENSITIVE_KEY_EXACT:
        return True
    return any(sub in normalized for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _replace_ipv6_match(match: re.Match[str]) -> str:
    candidate = match.group(0)
    try:
        ipaddress.IPv6Address(candidate)
    except ValueError:
        return candidate
    return "[REDACTED_IP]"


def _sanitize_string(
    value: str,
    *,
    counter: list[int],
    single_line: bool = False,
) -> str:
    """Deep-sanitize free text against secrets, raw IPs/emails, and terminal injection."""
    text = value
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    if single_line:
        cleaned = cleaned.replace("\r", " ").replace("\n", " ")

    def _apply(pattern: re.Pattern[str], repl: Any, current: str) -> str:
        updated, n = pattern.subn(repl, current)
        if n:
            counter[0] += n
        return updated

    cleaned = _apply(_PEM_PRIVATE_KEY_RE, "[REDACTED_PRIVATE_KEY]", cleaned)
    cleaned = _apply(_COOKIE_HEADER_RE, "Cookie: [REDACTED]", cleaned)
    cleaned = _apply(_AUTH_SCHEME_RE, "[REDACTED_AUTH]", cleaned)
    cleaned = _apply(_JWT_RE, "[REDACTED_TOKEN]", cleaned)
    cleaned = _apply(_KNOWN_API_KEY_RE, "[REDACTED_API_KEY]", cleaned)
    cleaned = _apply(
        _INLINE_SECRET_KV_RE,
        lambda m: f"{m.group('key')}{m.group('sep')}[REDACTED]",
        cleaned,
    )
    cleaned = _apply(_EMAIL_RE, "[REDACTED_EMAIL]", cleaned)
    cleaned = _apply(_IPV4_RE, "[REDACTED_IP]", cleaned)

    # Validate IPv6 candidates via ipaddress.IPv6Address so timestamps (HH:MM:SS) are untouched.
    def _ipv6_sub(m: re.Match[str]) -> str:
        replaced = _replace_ipv6_match(m)
        if replaced != m.group(0):
            counter[0] += 1
        return replaced

    cleaned = _IPV6_CANDIDATE_RE.sub(_ipv6_sub, cleaned)

    if len(cleaned) > MAX_STRING_LENGTH:
        cleaned = cleaned[: MAX_STRING_LENGTH - len("...[TRUNCATED]")] + "...[TRUNCATED]"
    return cleaned


def _sanitize_value(
    value: Any,
    *,
    counter: list[int],
    depth: int = 0,
    single_line: bool = False,
) -> Any:
    if depth > MAX_METADATA_DEPTH:
        counter[0] += 1
        return "[REDACTED_DEPTH_LIMIT]"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise ValueError("Non-finite numeric values (NaN/Infinity) are not allowed.")
        return value
    if isinstance(value, str):
        return _sanitize_string(value, counter=counter, single_line=single_line)
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for raw_k, raw_v in value.items():
            if not isinstance(raw_k, str):
                raise ValueError("Mapping keys in evidence records must be strings.")
            clean_k = _sanitize_string(raw_k, counter=counter, single_line=True)
            if _is_sensitive_key(raw_k):
                counter[0] += 1
                sanitized[clean_k] = "[REDACTED]"
            else:
                sanitized[clean_k] = _sanitize_value(
                    raw_v,
                    counter=counter,
                    depth=depth + 1,
                    single_line=single_line,
                )
        return sanitized
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_value(
                item,
                counter=counter,
                depth=depth + 1,
                single_line=single_line,
            )
            for item in value
        ]
    raise ValueError(
        f"Unsupported value type in evidence record: {type(value).__name__}"
    )


def _validate_non_empty_str(value: object, field_name: str, counter: list[int]) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return _sanitize_string(value, counter=counter, single_line=True)


def _validate_optional_str(
    value: object, field_name: str, counter: list[int]
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or null.")
    return _sanitize_string(value, counter=counter, single_line=True)


def _normalize_and_sanitize_event(
    raw_event: Mapping[str, Any], counter: list[int]
) -> dict[str, Any]:
    if not isinstance(raw_event, Mapping):
        raise ValueError("Each runtime event must be a JSON object/mapping.")

    missing = EVENT_REQUIRED_FIELDS - set(raw_event.keys())
    if missing:
        raise ValueError(
            f"Runtime event missing required fields: {', '.join(sorted(missing))}"
        )

    # Strip any unexpected top-level fields (especially accidentally attached secrets)
    # so preserved records strictly conform to specification/event.schema.json.
    for extra_key in set(raw_event.keys()) - EVENT_ALLOWED_FIELDS:
        if isinstance(extra_key, str) and _is_sensitive_key(extra_key):
            counter[0] += 1

    schema_version = raw_event["schema_version"]
    if not isinstance(schema_version, str) or not _SEMVER_RE.match(schema_version):
        raise ValueError("event.schema_version must match semver X.Y.Z.")

    event_type = raw_event["event_type"]
    if not isinstance(event_type, str) or event_type not in VALID_EVENT_TYPES:
        raise ValueError(f"Unsupported event.event_type: {event_type!r}")

    _, occurred_at = _parse_rfc3339(raw_event["occurred_at"], "event.occurred_at")

    features_raw = raw_event["features"]
    if not isinstance(features_raw, Mapping):
        raise ValueError("event.features must be an object/mapping.")
    features: dict[str, Any] = {}
    for fk, fv in features_raw.items():
        if not isinstance(fk, str):
            raise ValueError("event.features keys must be strings.")
        if fv is not None and not isinstance(fv, (str, int, float, bool)):
            raise ValueError(
                f"event.features[{fk!r}] must be a scalar or null, got {type(fv).__name__}."
            )
        clean_fk = _sanitize_string(fk, counter=counter, single_line=True)
        if _is_sensitive_key(fk):
            counter[0] += 1
            features[clean_fk] = "[REDACTED]"
        else:
            features[clean_fk] = _sanitize_value(
                fv, counter=counter, depth=1, single_line=True
            )

    event: dict[str, Any] = {
        "schema_version": schema_version,
        "event_id": _validate_non_empty_str(raw_event["event_id"], "event.event_id", counter),
        "event_version": _validate_non_empty_str(
            raw_event["event_version"], "event.event_version", counter
        ),
        "event_type": event_type,
        "occurred_at": occurred_at,
        "application_id": _validate_non_empty_str(
            raw_event["application_id"], "event.application_id", counter
        ),
        "features": features,
    }

    for nullable_key in ("source_key", "account_key", "session_key", "route", "method"):
        if nullable_key in raw_event:
            event[nullable_key] = _validate_optional_str(
                raw_event[nullable_key], f"event.{nullable_key}", counter
            )

    if "status_class" in raw_event:
        status_class = raw_event["status_class"]
        if status_class is not None:
            if not isinstance(status_class, str) or not _STATUS_CLASS_RE.match(status_class):
                raise ValueError("event.status_class must match ^[1-5]xx$ or be null.")
        event["status_class"] = status_class

    if "outcome" in raw_event:
        outcome = raw_event["outcome"]
        if outcome not in VALID_OUTCOMES:
            raise ValueError(f"Invalid event.outcome: {outcome!r}")
        event["outcome"] = outcome

    if "metadata" in raw_event:
        meta_raw = raw_event["metadata"]
        if not isinstance(meta_raw, Mapping):
            raise ValueError("event.metadata must be an object/mapping.")
        event["metadata"] = _sanitize_value(meta_raw, counter=counter, depth=0)

    return event


def _normalize_and_sanitize_risk(
    raw_risk: Mapping[str, Any], counter: list[int]
) -> dict[str, Any]:
    if not isinstance(raw_risk, Mapping):
        raise ValueError("incident.risk must be a JSON object/mapping.")
    missing = RISK_REQUIRED_FIELDS - set(raw_risk.keys())
    if missing:
        raise ValueError(
            f"incident.risk missing required fields: {', '.join(sorted(missing))}"
        )

    schema_version = raw_risk["schema_version"]
    if not isinstance(schema_version, str) or not _SEMVER_RE.match(schema_version):
        raise ValueError("risk.schema_version must match semver X.Y.Z.")

    score = raw_risk["score"]
    if not _is_finite_number(score) or score < 0:
        raise ValueError("risk.score must be a finite number >= 0.")

    band = raw_risk["band"]
    if not isinstance(band, str) or band not in _RISK_BAND_RANK:
        raise ValueError(f"Invalid risk.band: {band!r}")

    _, calculated_at = _parse_rfc3339(raw_risk["calculated_at"], "risk.calculated_at")

    contributions_raw = raw_risk["contributions"]
    if not isinstance(contributions_raw, Sequence) or isinstance(
        contributions_raw, (str, bytes)
    ):
        raise ValueError("risk.contributions must be an array.")

    contributions: list[dict[str, Any]] = []
    for contrib in contributions_raw:
        if not isinstance(contrib, Mapping):
            raise ValueError("Each risk contribution must be an object/mapping.")
        c_missing = CONTRIBUTION_REQUIRED_FIELDS - set(contrib.keys())
        if c_missing:
            raise ValueError(
                f"risk contribution missing fields: {', '.join(sorted(c_missing))}"
            )
        rule_id = contrib["rule_id"]
        if not isinstance(rule_id, str) or not _RULE_ID_RE.match(rule_id):
            raise ValueError(f"Invalid risk contribution rule_id: {rule_id!r}")
        rule_version = contrib["rule_version"]
        if not isinstance(rule_version, str):
            raise ValueError("risk contribution rule_version must be a string.")
        c_val = contrib["value"]
        if not _is_finite_number(c_val) or c_val < 0:
            raise ValueError("risk contribution value must be a finite number >= 0.")
        reason = _validate_non_empty_str(
            contrib["reason"], "risk.contribution.reason", counter
        )
        c_doc: dict[str, Any] = {
            "rule_id": rule_id,
            "rule_version": _sanitize_string(
                rule_version, counter=counter, single_line=True
            ),
            "value": c_val,
            "reason": reason,
        }
        if "evidence_refs" in contrib:
            refs_raw = contrib["evidence_refs"]
            if not isinstance(refs_raw, Sequence) or isinstance(refs_raw, (str, bytes)):
                raise ValueError("risk contribution evidence_refs must be an array.")
            seen: set[str] = set()
            refs: list[str] = []
            for r in refs_raw:
                if not isinstance(r, str):
                    raise ValueError("evidence_refs entries must be strings.")
                clean_r = _sanitize_string(r, counter=counter, single_line=True)
                if clean_r not in seen:
                    seen.add(clean_r)
                    refs.append(clean_r)
            c_doc["evidence_refs"] = refs
        contributions.append(c_doc)

    risk: dict[str, Any] = {
        "schema_version": schema_version,
        "score": score,
        "band": band,
        "contributions": contributions,
        "calculated_at": calculated_at,
    }
    if "model_version" in raw_risk:
        mv = raw_risk["model_version"]
        if not isinstance(mv, str):
            raise ValueError("risk.model_version must be a string.")
        risk["model_version"] = _sanitize_string(mv, counter=counter, single_line=True)
    return risk


def _normalize_and_sanitize_incident(
    raw_incident: Mapping[str, Any], counter: list[int]
) -> dict[str, Any]:
    if not isinstance(raw_incident, Mapping):
        raise ValueError("Each incident must be a JSON object/mapping.")

    missing = INCIDENT_REQUIRED_FIELDS - set(raw_incident.keys())
    if missing:
        raise ValueError(
            f"Incident missing required fields: {', '.join(sorted(missing))}"
        )

    for extra_key in set(raw_incident.keys()) - INCIDENT_ALLOWED_FIELDS:
        if isinstance(extra_key, str) and _is_sensitive_key(extra_key):
            counter[0] += 1

    schema_version = raw_incident["schema_version"]
    if not isinstance(schema_version, str) or not _SEMVER_RE.match(schema_version):
        raise ValueError("incident.schema_version must match semver X.Y.Z.")

    status = raw_incident["status"]
    if not isinstance(status, str) or status not in VALID_INCIDENT_STATUSES:
        raise ValueError(f"Invalid incident.status: {status!r}")

    confidence = raw_incident["confidence"]
    if not isinstance(confidence, str) or confidence not in VALID_CONFIDENCES:
        raise ValueError(f"Invalid incident.confidence: {confidence!r}")

    _, created_at = _parse_rfc3339(raw_incident["created_at"], "incident.created_at")
    _, updated_at = _parse_rfc3339(raw_incident["updated_at"], "incident.updated_at")

    evidence_refs_raw = raw_incident["evidence_refs"]
    if not isinstance(evidence_refs_raw, Sequence) or isinstance(
        evidence_refs_raw, (str, bytes)
    ):
        raise ValueError("incident.evidence_refs must be an array.")
    seen_refs: set[str] = set()
    evidence_refs: list[str] = []
    for ref in evidence_refs_raw:
        if not isinstance(ref, str):
            raise ValueError("incident.evidence_refs entries must be strings.")
        clean_ref = _sanitize_string(ref, counter=counter, single_line=True)
        if clean_ref not in seen_refs:
            seen_refs.add(clean_ref)
            evidence_refs.append(clean_ref)

    timeline_raw = raw_incident["timeline"]
    if not isinstance(timeline_raw, Sequence) or isinstance(timeline_raw, (str, bytes)):
        raise ValueError("incident.timeline must be an array.")
    timeline: list[dict[str, Any]] = []
    for entry in timeline_raw:
        if not isinstance(entry, Mapping):
            raise ValueError("Each incident timeline entry must be an object/mapping.")
        t_missing = TIMELINE_REQUIRED_FIELDS - set(entry.keys())
        if t_missing:
            raise ValueError(
                f"incident.timeline entry missing fields: {', '.join(sorted(t_missing))}"
            )
        _, t_at = _parse_rfc3339(entry["occurred_at"], "incident.timeline.occurred_at")
        t_type = entry["type"]
        if not isinstance(t_type, str):
            raise ValueError("incident.timeline.type must be a string.")
        t_doc: dict[str, Any] = {
            "occurred_at": t_at,
            "type": _sanitize_string(t_type, counter=counter, single_line=True),
            "summary": _validate_non_empty_str(
                entry["summary"], "incident.timeline.summary", counter
            ),
        }
        if "event_ref" in entry:
            t_doc["event_ref"] = _validate_optional_str(
                entry["event_ref"], "incident.timeline.event_ref", counter
            )
        timeline.append(t_doc)

    incident: dict[str, Any] = {
        "schema_version": schema_version,
        "incident_id": _validate_non_empty_str(
            raw_incident["incident_id"], "incident.incident_id", counter
        ),
        "application_id": _validate_non_empty_str(
            raw_incident["application_id"], "incident.application_id", counter
        ),
        "title": _validate_non_empty_str(
            raw_incident["title"], "incident.title", counter
        ),
        "status": status,
        "classification": _validate_non_empty_str(
            raw_incident["classification"], "incident.classification", counter
        ),
        "confidence": confidence,
        "risk": _normalize_and_sanitize_risk(raw_incident["risk"], counter),
        "evidence_refs": evidence_refs,
        "timeline": timeline,
        "created_at": created_at,
        "updated_at": updated_at,
    }

    if "rule_ids" in raw_incident:
        rids_raw = raw_incident["rule_ids"]
        if not isinstance(rids_raw, Sequence) or isinstance(rids_raw, (str, bytes)):
            raise ValueError("incident.rule_ids must be an array.")
        seen_rids: set[str] = set()
        rule_ids: list[str] = []
        for rid in rids_raw:
            if not isinstance(rid, str) or not _RULE_ID_RE.match(rid):
                raise ValueError(f"Invalid incident.rule_ids entry: {rid!r}")
            if rid not in seen_rids:
                seen_rids.add(rid)
                rule_ids.append(rid)
        incident["rule_ids"] = rule_ids

    if "recommended_actions" in raw_incident:
        actions_raw = raw_incident["recommended_actions"]
        if not isinstance(actions_raw, Sequence) or isinstance(actions_raw, (str, bytes)):
            raise ValueError("incident.recommended_actions must be an array.")
        actions: list[str] = []
        for action in actions_raw:
            if not isinstance(action, str):
                raise ValueError("incident.recommended_actions entries must be strings.")
            actions.append(_sanitize_string(action, counter=counter, single_line=True))
        incident["recommended_actions"] = actions

    if "metadata" in raw_incident:
        meta_raw = raw_incident["metadata"]
        if not isinstance(meta_raw, Mapping):
            raise ValueError("incident.metadata must be an object/mapping.")
        incident["metadata"] = _sanitize_value(meta_raw, counter=counter, depth=0)

    return incident


# ---------------------------------------------------------------------------
# 1. Evidence Preservation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidenceBundle:
    """Immutable, sanitized, tamper-evident container of preserved runtime evidence."""

    schema_version: str
    preserved_at: str
    events: tuple[dict[str, Any], ...]
    incidents: tuple[dict[str, Any], ...]
    record_count: int
    event_count: int
    incident_count: int
    truncated: bool
    truncated_events: bool
    truncated_incidents: bool
    redactions_applied: int
    evidence_sha256: str
    bundle_sha256: str

    def verify_integrity(self) -> bool:
        """Return True iff the bundle's content and custody digests match."""
        return verify_evidence_bundle(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "preserved_at": self.preserved_at,
            "record_count": self.record_count,
            "event_count": self.event_count,
            "incident_count": self.incident_count,
            "truncated": self.truncated,
            "truncated_events": self.truncated_events,
            "truncated_incidents": self.truncated_incidents,
            "redactions_applied": self.redactions_applied,
            "evidence_sha256": self.evidence_sha256,
            "bundle_sha256": self.bundle_sha256,
            "events": copy.deepcopy(list(self.events)),
            "incidents": copy.deepcopy(list(self.incidents)),
        }


def _compute_bundle_digests(
    *,
    schema_version: str,
    preserved_at: str,
    events: Sequence[Mapping[str, Any]],
    incidents: Sequence[Mapping[str, Any]],
    record_count: int,
    event_count: int,
    incident_count: int,
    truncated: bool,
    truncated_events: bool,
    truncated_incidents: bool,
    redactions_applied: int,
) -> tuple[str, str]:
    evidence_payload = {
        "events": list(events),
        "incidents": list(incidents),
    }
    evidence_sha256 = _sha256_canonical(evidence_payload)
    envelope_payload = {
        "schema_version": schema_version,
        "preserved_at": preserved_at,
        "record_count": record_count,
        "event_count": event_count,
        "incident_count": incident_count,
        "truncated": truncated,
        "truncated_events": truncated_events,
        "truncated_incidents": truncated_incidents,
        "redactions_applied": redactions_applied,
        "evidence_sha256": evidence_sha256,
    }
    bundle_sha256 = _sha256_canonical(envelope_payload)
    return evidence_sha256, bundle_sha256


def _validate_positive_cap(value: int, hard_max: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer.")
    if value < 1 or value > hard_max:
        raise ValueError(f"{name} must be between 1 and {hard_max}.")
    return value


def _ensure_record_iterable(records: Any, name: str) -> Iterable[Mapping[str, Any]]:
    if isinstance(records, (str, bytes, bytearray, Mapping)):
        raise ValueError(f"{name} must be an iterable of record mappings.")
    try:
        iter(records)
    except TypeError as exc:
        raise ValueError(f"{name} must be an iterable of record mappings.") from exc
    return records


def preserve_evidence(
    events: Iterable[Mapping[str, Any]],
    incidents: Iterable[Mapping[str, Any]] = (),
    *,
    preserved_at: str | None = None,
    max_events: int = MAX_EVENTS,
    max_incidents: int = MAX_INCIDENTS,
) -> EvidenceBundle:
    """Validate, deep-sanitize, bound, and digest runtime events and incidents.

    Raises ``ValueError`` (fail-closed) on malformed inputs or invalid caps.
    """
    cap_events = _validate_positive_cap(max_events, MAX_EVENTS, "max_events")
    cap_incidents = _validate_positive_cap(max_incidents, MAX_INCIDENTS, "max_incidents")

    events_iter = _ensure_record_iterable(events, "events")
    incidents_iter = _ensure_record_iterable(incidents, "incidents")

    if preserved_at is None:
        normalized_preserved_at = _utc_now_rfc3339()
    else:
        _, normalized_preserved_at = _parse_rfc3339(preserved_at, "preserved_at")

    counter = [0]
    sanitized_events: list[dict[str, Any]] = []
    truncated_events = False
    for raw_event in events_iter:
        if len(sanitized_events) >= cap_events:
            truncated_events = True
            break
        sanitized_events.append(_normalize_and_sanitize_event(raw_event, counter))

    sanitized_incidents: list[dict[str, Any]] = []
    truncated_incidents = False
    for raw_incident in incidents_iter:
        if len(sanitized_incidents) >= cap_incidents:
            truncated_incidents = True
            break
        sanitized_incidents.append(
            _normalize_and_sanitize_incident(raw_incident, counter)
        )

    event_count = len(sanitized_events)
    incident_count = len(sanitized_incidents)
    record_count = event_count + incident_count
    truncated = truncated_events or truncated_incidents
    redactions_applied = counter[0]

    evidence_sha256, bundle_sha256 = _compute_bundle_digests(
        schema_version=ANALYSIS_SCHEMA_VERSION,
        preserved_at=normalized_preserved_at,
        events=sanitized_events,
        incidents=sanitized_incidents,
        record_count=record_count,
        event_count=event_count,
        incident_count=incident_count,
        truncated=truncated,
        truncated_events=truncated_events,
        truncated_incidents=truncated_incidents,
        redactions_applied=redactions_applied,
    )

    return EvidenceBundle(
        schema_version=ANALYSIS_SCHEMA_VERSION,
        preserved_at=normalized_preserved_at,
        events=tuple(sanitized_events),
        incidents=tuple(sanitized_incidents),
        record_count=record_count,
        event_count=event_count,
        incident_count=incident_count,
        truncated=truncated,
        truncated_events=truncated_events,
        truncated_incidents=truncated_incidents,
        redactions_applied=redactions_applied,
        evidence_sha256=evidence_sha256,
        bundle_sha256=bundle_sha256,
    )


def verify_evidence_bundle(bundle: EvidenceBundle) -> bool:
    """Verify SHA-256 content and custody digests of an ``EvidenceBundle``."""
    if not isinstance(bundle, EvidenceBundle):
        return False
    if bundle.event_count != len(bundle.events):
        return False
    if bundle.incident_count != len(bundle.incidents):
        return False
    if bundle.record_count != bundle.event_count + bundle.incident_count:
        return False
    try:
        expected_evidence_sha, expected_bundle_sha = _compute_bundle_digests(
            schema_version=bundle.schema_version,
            preserved_at=bundle.preserved_at,
            events=bundle.events,
            incidents=bundle.incidents,
            record_count=bundle.record_count,
            event_count=bundle.event_count,
            incident_count=bundle.incident_count,
            truncated=bundle.truncated,
            truncated_events=bundle.truncated_events,
            truncated_incidents=bundle.truncated_incidents,
            redactions_applied=bundle.redactions_applied,
        )
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(
        bundle.evidence_sha256, expected_evidence_sha
    ) and hmac.compare_digest(bundle.bundle_sha256, expected_bundle_sha)


# ---------------------------------------------------------------------------
# 2. Incident Timeline Reconstruction
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TimelineEntry:
    """Single deterministic chronological entry in a reconstructed timeline."""

    sequence: int
    occurred_at: str
    elapsed_seconds: float
    delta_from_previous_seconds: float
    phase: str
    source_kind: str
    entry_type: str
    summary: str
    event_ref: str | None
    incident_ref: str | None
    application_id: str
    source_key: str | None = None
    account_key: str | None = None
    session_key: str | None = None
    route: str | None = None
    method: str | None = None
    status_class: str | None = None
    outcome: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "occurred_at": self.occurred_at,
            "elapsed_seconds": self.elapsed_seconds,
            "delta_from_previous_seconds": self.delta_from_previous_seconds,
            "phase": self.phase,
            "source_kind": self.source_kind,
            "entry_type": self.entry_type,
            "summary": self.summary,
            "event_ref": self.event_ref,
            "incident_ref": self.incident_ref,
            "application_id": self.application_id,
            "source_key": self.source_key,
            "account_key": self.account_key,
            "session_key": self.session_key,
            "route": self.route,
            "method": self.method,
            "status_class": self.status_class,
            "outcome": self.outcome,
        }


def classify_event_phase(event_type: str) -> str:
    """Map a normalized Klyvex runtime event_type to an operational phase label."""
    if event_type in ("request.malformed", "request.observed"):
        return "reconnaissance_or_malformed"
    if event_type in ("auth.login_failure", "auth.login_success", "auth.password_reset"):
        return "authentication_pressure"
    if event_type == "authorization.denied":
        return "authorization_probing"
    if event_type in ("session.created", "session.rotated", "session.invalidated"):
        return "session_anomaly"
    if event_type in ("admin.auth_failure", "admin.auth_success", "admin.action"):
        return "administrative_targeting"
    return "incident_recorded"


def _summarize_event(event: Mapping[str, Any]) -> str:
    parts = [event["event_type"]]
    method = event.get("method")
    route = event.get("route")
    if method and route:
        parts.append(f"{method.upper()} {route}")
    elif route:
        parts.append(route)
    elif method:
        parts.append(method.upper())
    status_class = event.get("status_class")
    if status_class:
        parts.append(f"status={status_class}")
    outcome = event.get("outcome")
    if outcome:
        parts.append(f"outcome={outcome}")
    return " ".join(parts)


def reconstruct_timeline(bundle: EvidenceBundle) -> tuple[TimelineEntry, ...]:
    """Merge events and incident timeline entries into a deterministic chronological timeline."""
    if not isinstance(bundle, EvidenceBundle):
        raise ValueError("reconstruct_timeline requires an EvidenceBundle.")

    raw_rows: list[tuple[tuple[datetime, int, str, str, int], dict[str, Any]]] = []
    idx = 0

    for event in bundle.events:
        dt, occurred_at = _parse_rfc3339(event["occurred_at"], "event.occurred_at")
        event_id = event["event_id"]
        sort_key = (dt, 0, event_id, "", idx)
        raw_rows.append(
            (
                sort_key,
                {
                    "dt": dt,
                    "occurred_at": occurred_at,
                    "phase": classify_event_phase(event["event_type"]),
                    "source_kind": "event",
                    "entry_type": event["event_type"],
                    "summary": _summarize_event(event),
                    "event_ref": event_id,
                    "incident_ref": None,
                    "application_id": event["application_id"],
                    "source_key": event.get("source_key"),
                    "account_key": event.get("account_key"),
                    "session_key": event.get("session_key"),
                    "route": event.get("route"),
                    "method": event.get("method"),
                    "status_class": event.get("status_class"),
                    "outcome": event.get("outcome"),
                },
            )
        )
        idx += 1

    for incident in bundle.incidents:
        incident_id = incident["incident_id"]
        app_id = incident["application_id"]
        tl_entries = incident.get("timeline") or []
        if tl_entries:
            for item in tl_entries:
                dt, occurred_at = _parse_rfc3339(
                    item["occurred_at"], "incident.timeline.occurred_at"
                )
                ev_ref = item.get("event_ref")
                sort_key = (dt, 1, ev_ref or "", incident_id, idx)
                raw_rows.append(
                    (
                        sort_key,
                        {
                            "dt": dt,
                            "occurred_at": occurred_at,
                            "phase": "incident_recorded",
                            "source_kind": "incident_timeline",
                            "entry_type": item["type"],
                            "summary": item["summary"],
                            "event_ref": ev_ref,
                            "incident_ref": incident_id,
                            "application_id": app_id,
                        },
                    )
                )
                idx += 1
        else:
            dt, created_at = _parse_rfc3339(
                incident["created_at"], "incident.created_at"
            )
            sort_key = (dt, 1, "", incident_id, idx)
            raw_rows.append(
                (
                    sort_key,
                    {
                        "dt": dt,
                        "occurred_at": created_at,
                        "phase": "incident_recorded",
                        "source_kind": "incident_created",
                        "entry_type": "incident.created",
                        "summary": f"{incident['title']} ({incident['classification']})",
                        "event_ref": None,
                        "incident_ref": incident_id,
                        "application_id": app_id,
                    },
                )
            )
            idx += 1

    raw_rows.sort(key=lambda pair: pair[0])

    if not raw_rows:
        return ()

    first_dt = raw_rows[0][1]["dt"]
    prev_dt = first_dt
    timeline_entries: list[TimelineEntry] = []

    for seq, (_, row) in enumerate(raw_rows, start=1):
        cur_dt = row["dt"]
        elapsed = round((cur_dt - first_dt).total_seconds(), 3)
        delta_prev = round((cur_dt - prev_dt).total_seconds(), 3)
        prev_dt = cur_dt
        timeline_entries.append(
            TimelineEntry(
                sequence=seq,
                occurred_at=row["occurred_at"],
                elapsed_seconds=elapsed,
                delta_from_previous_seconds=delta_prev,
                phase=row["phase"],
                source_kind=row["source_kind"],
                entry_type=row["entry_type"],
                summary=row["summary"],
                event_ref=row["event_ref"],
                incident_ref=row["incident_ref"],
                application_id=row["application_id"],
                source_key=row.get("source_key"),
                account_key=row.get("account_key"),
                session_key=row.get("session_key"),
                route=row.get("route"),
                method=row.get("method"),
                status_class=row.get("status_class"),
                outcome=row.get("outcome"),
            )
        )

    return tuple(timeline_entries)


# ---------------------------------------------------------------------------
# 3. Related Activity Grouping
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ActivityCluster:
    """Deterministic pseudonymous behavioral grouping of related telemetry."""

    cluster_id: str
    grouping_label: str
    attribution_disclaimer: str
    application_id: str
    first_seen: str
    last_seen: str
    duration_seconds: float
    event_count: int
    incident_count: int
    event_ids: tuple[str, ...]
    incident_ids: tuple[str, ...]
    source_keys: tuple[str, ...]
    account_keys: tuple[str, ...]
    session_keys: tuple[str, ...]
    routes: tuple[str, ...]
    linking_dimensions: tuple[str, ...]
    event_types: tuple[str, ...]
    phases: tuple[str, ...]
    rule_ids: tuple[str, ...]
    max_risk_band: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "grouping_label": self.grouping_label,
            "attribution_disclaimer": self.attribution_disclaimer,
            "application_id": self.application_id,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
            "event_count": self.event_count,
            "incident_count": self.incident_count,
            "event_ids": list(self.event_ids),
            "incident_ids": list(self.incident_ids),
            "correlation_keys": {
                "source_keys": list(self.source_keys),
                "account_keys": list(self.account_keys),
                "session_keys": list(self.session_keys),
                "routes": list(self.routes),
            },
            "linking_dimensions": list(self.linking_dimensions),
            "event_types": list(self.event_types),
            "phases": list(self.phases),
            "rule_ids": list(self.rule_ids),
            "max_risk_band": self.max_risk_band,
        }


def _is_correlatable_key(value: str | None) -> bool:
    if not value or not value.strip():
        return False
    return value not in _REDACTED_PLACEHOLDERS


class _UnionFind:
    def __init__(self, size: int) -> None:
        self._parent = list(range(size))

    def find(self, x: int) -> int:
        while self._parent[x] != x:
            self._parent[x] = self._parent[self._parent[x]]
            x = self._parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self._parent[rb] = ra
            else:
                self._parent[ra] = rb


def _has_conflicting_identity_keys(
    ev_a: Mapping[str, Any], ev_b: Mapping[str, Any]
) -> bool:
    for key_name in ("source_key", "account_key", "session_key"):
        va = ev_a.get(key_name)
        vb = ev_b.get(key_name)
        if _is_correlatable_key(va) and _is_correlatable_key(vb) and va != vb:
            return True
    return False


def _incident_rule_ids(incident: Mapping[str, Any]) -> set[str]:
    rids: set[str] = set(incident.get("rule_ids") or ())
    risk = incident.get("risk") or {}
    for contrib in risk.get("contributions") or ():
        rid = contrib.get("rule_id")
        if rid:
            rids.add(rid)
    return rids


def _incident_event_refs(incident: Mapping[str, Any]) -> set[str]:
    refs: set[str] = set(incident.get("evidence_refs") or ())
    for item in incident.get("timeline") or ():
        ev_ref = item.get("event_ref")
        if ev_ref:
            refs.add(ev_ref)
    risk = incident.get("risk") or {}
    for contrib in risk.get("contributions") or ():
        for ref in contrib.get("evidence_refs") or ():
            refs.add(ref)
    return refs


def group_related_activity(
    bundle: EvidenceBundle,
    *,
    window_seconds: int = DEFAULT_CLUSTER_WINDOW_SECONDS,
) -> tuple[ActivityCluster, ...]:
    """Group related events and incidents into deterministic pseudonymous clusters."""
    if not isinstance(bundle, EvidenceBundle):
        raise ValueError("group_related_activity requires an EvidenceBundle.")
    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, int)
        or window_seconds < 1
        or window_seconds > MAX_CLUSTER_WINDOW_SECONDS
    ):
        raise ValueError(
            f"window_seconds must be an integer between 1 and {MAX_CLUSTER_WINDOW_SECONDS}."
        )

    indexed_events: list[tuple[datetime, str, int, dict[str, Any]]] = []
    for idx, event in enumerate(bundle.events):
        dt, _ = _parse_rfc3339(event["occurred_at"], "event.occurred_at")
        indexed_events.append((dt, event["event_id"], idx, event))
    indexed_events.sort(key=lambda item: (item[0], item[1], item[2]))

    n_events = len(indexed_events)
    uf = _UnionFind(n_events)
    link_reasons: dict[int, set[str]] = defaultdict(set)

    # Track the most recent event index & timestamp per (app_id, key_name, key_value).
    last_seen_identity: dict[tuple[str, str, str], tuple[int, datetime]] = {}
    # For route fallback correlation, track recent events sharing (app_id, route) within window.
    recent_by_route: dict[tuple[str, str], list[tuple[int, datetime]]] = defaultdict(list)

    for i, (dt, _, _, event) in enumerate(indexed_events):
        app_id = event["application_id"]
        for key_name in ("source_key", "account_key", "session_key"):
            key_val = event.get(key_name)
            if _is_correlatable_key(key_val):
                bucket = (app_id, key_name, key_val)  # type: ignore[arg-type]
                prev = last_seen_identity.get(bucket)
                if prev is not None:
                    prev_idx, prev_dt = prev
                    if (dt - prev_dt).total_seconds() <= window_seconds:
                        uf.union(prev_idx, i)
                        link_reasons[prev_idx].add(key_name)
                        link_reasons[i].add(key_name)
                last_seen_identity[bucket] = (i, dt)

        route = event.get("route")
        if _is_correlatable_key(route):
            r_bucket = (app_id, route)  # type: ignore[arg-type]
            # Prune stale entries outside the sliding time proximity window.
            active_route_entries = [
                (p_idx, p_dt)
                for p_idx, p_dt in recent_by_route[r_bucket]
                if (dt - p_dt).total_seconds() <= window_seconds
            ]
            for p_idx, _ in active_route_entries:
                prev_ev = indexed_events[p_idx][3]
                if not _has_conflicting_identity_keys(prev_ev, event):
                    uf.union(p_idx, i)
                    link_reasons[p_idx].add("route")
                    link_reasons[i].add("route")
            active_route_entries.append((i, dt))
            recent_by_route[r_bucket] = active_route_entries

    groups: dict[int, list[int]] = defaultdict(list)
    event_id_to_root: dict[str, int] = {}
    for i in range(n_events):
        root = uf.find(i)
        groups[root].append(i)
        event_id_to_root[indexed_events[i][1]] = root

    # Associate incidents with event clusters via evidence_refs; keep unlinked incidents
    # as standalone deterministic clusters.
    cluster_incidents: dict[int, list[dict[str, Any]]] = defaultdict(list)
    standalone_incidents: list[dict[str, Any]] = []

    for incident in bundle.incidents:
        matched_roots: set[int] = set()
        for ref in _incident_event_refs(incident):
            root = event_id_to_root.get(ref)
            if root is not None:
                matched_roots.add(root)
        if matched_roots:
            for root in sorted(matched_roots):
                cluster_incidents[root].append(incident)
        else:
            standalone_incidents.append(incident)

    built_clusters: list[tuple[tuple[datetime, str], ActivityCluster]] = []

    for root, member_indices in groups.items():
        member_events = [indexed_events[i][3] for i in member_indices]
        member_dts = [indexed_events[i][0] for i in member_indices]
        linked_incidents = cluster_incidents.get(root, [])

        app_id = member_events[0]["application_id"]
        all_dts = list(member_dts)
        for inc in linked_incidents:
            c_dt, _ = _parse_rfc3339(inc["created_at"], "incident.created_at")
            all_dts.append(c_dt)
            for item in inc.get("timeline") or ():
                t_dt, _ = _parse_rfc3339(
                    item["occurred_at"], "incident.timeline.occurred_at"
                )
                all_dts.append(t_dt)

        first_dt = min(all_dts)
        last_dt = max(all_dts)
        _, first_seen = _parse_rfc3339(
            first_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            if first_dt.microsecond
            else first_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "first_seen",
        )
        _, last_seen = _parse_rfc3339(
            last_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            if last_dt.microsecond
            else last_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "last_seen",
        )

        event_ids = tuple(e["event_id"] for e in member_events)
        incident_ids = tuple(sorted({inc["incident_id"] for inc in linked_incidents}))
        source_keys = tuple(
            sorted(
                {
                    e["source_key"]
                    for e in member_events
                    if _is_correlatable_key(e.get("source_key"))
                }
            )
        )
        account_keys = tuple(
            sorted(
                {
                    e["account_key"]
                    for e in member_events
                    if _is_correlatable_key(e.get("account_key"))
                }
            )
        )
        session_keys = tuple(
            sorted(
                {
                    e["session_key"]
                    for e in member_events
                    if _is_correlatable_key(e.get("session_key"))
                }
            )
        )
        routes = tuple(
            sorted(
                {
                    e["route"]
                    for e in member_events
                    if _is_correlatable_key(e.get("route"))
                }
            )
        )

        dims: set[str] = set()
        for idx in member_indices:
            dims.update(link_reasons.get(idx, ()))
        if linked_incidents:
            dims.add("evidence_ref")

        event_types = tuple(sorted({e["event_type"] for e in member_events}))
        phases_set = {classify_event_phase(e["event_type"]) for e in member_events}
        if linked_incidents:
            phases_set.add("incident_recorded")
        phases = tuple(p for p in VALID_PHASES if p in phases_set)

        rids: set[str] = set()
        max_band: str | None = None
        for inc in linked_incidents:
            rids.update(_incident_rule_ids(inc))
            band = inc["risk"]["band"]
            if max_band is None or _RISK_BAND_RANK[band] > _RISK_BAND_RANK[max_band]:
                max_band = band

        cluster_id = "cluster-" + _sha256_canonical(
            {
                "application_id": app_id,
                "event_ids": list(event_ids),
                "incident_ids": list(incident_ids),
            }
        )[:12]

        cluster = ActivityCluster(
            cluster_id=cluster_id,
            grouping_label="pseudonymous_behavioral_grouping",
            attribution_disclaimer=PSEUDONYMOUS_ATTRIBUTION_NOTE,
            application_id=app_id,
            first_seen=first_seen,
            last_seen=last_seen,
            duration_seconds=round((last_dt - first_dt).total_seconds(), 3),
            event_count=len(event_ids),
            incident_count=len(incident_ids),
            event_ids=event_ids,
            incident_ids=incident_ids,
            source_keys=source_keys,
            account_keys=account_keys,
            session_keys=session_keys,
            routes=routes,
            linking_dimensions=tuple(sorted(dims)),
            event_types=event_types,
            phases=phases,
            rule_ids=tuple(sorted(rids)),
            max_risk_band=max_band,
        )
        built_clusters.append(((first_dt, cluster_id), cluster))

    for inc in standalone_incidents:
        c_dt, created_at = _parse_rfc3339(inc["created_at"], "incident.created_at")
        all_dts = [c_dt]
        for item in inc.get("timeline") or ():
            t_dt, _ = _parse_rfc3339(
                item["occurred_at"], "incident.timeline.occurred_at"
            )
            all_dts.append(t_dt)
        first_dt = min(all_dts)
        last_dt = max(all_dts)
        _, first_seen = _parse_rfc3339(
            first_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            if first_dt.microsecond
            else first_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "first_seen",
        )
        _, last_seen = _parse_rfc3339(
            last_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            if last_dt.microsecond
            else last_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "last_seen",
        )
        inc_id = inc["incident_id"]
        app_id = inc["application_id"]
        cluster_id = "cluster-" + _sha256_canonical(
            {
                "application_id": app_id,
                "event_ids": [],
                "incident_ids": [inc_id],
            }
        )[:12]
        cluster = ActivityCluster(
            cluster_id=cluster_id,
            grouping_label="pseudonymous_behavioral_grouping",
            attribution_disclaimer=PSEUDONYMOUS_ATTRIBUTION_NOTE,
            application_id=app_id,
            first_seen=first_seen,
            last_seen=last_seen,
            duration_seconds=round((last_dt - first_dt).total_seconds(), 3),
            event_count=0,
            incident_count=1,
            event_ids=(),
            incident_ids=(inc_id,),
            source_keys=(),
            account_keys=(),
            session_keys=(),
            routes=(),
            linking_dimensions=("incident_only",),
            event_types=(),
            phases=("incident_recorded",),
            rule_ids=tuple(sorted(_incident_rule_ids(inc))),
            max_risk_band=inc["risk"]["band"],
        )
        built_clusters.append(((first_dt, cluster_id), cluster))

    built_clusters.sort(key=lambda pair: pair[0])
    return tuple(cluster for _, cluster in built_clusters)


# ---------------------------------------------------------------------------
# 4. Behavioral Indicator Derivation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BehavioralIndicator:
    """Observable defensive indicator derived strictly from recorded telemetry."""

    indicator_id: str
    indicator_type: str
    value: str
    confidence: str
    observation_count: int
    evidence_refs: tuple[str, ...]
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator_id": self.indicator_id,
            "indicator_type": self.indicator_type,
            "value": self.value,
            "confidence": self.confidence,
            "observation_count": self.observation_count,
            "evidence_refs": list(self.evidence_refs),
            "details": copy.deepcopy(self.details),
        }


def _make_indicator(
    *,
    indicator_type: str,
    value: str,
    confidence: str,
    observation_count: int,
    evidence_refs: Iterable[str],
    details: Mapping[str, Any] | None = None,
) -> BehavioralIndicator:
    sorted_refs = tuple(sorted(set(evidence_refs)))
    ind_id = "ind-" + _sha256_canonical(
        {"indicator_type": indicator_type, "value": value}
    )[:12]
    return BehavioralIndicator(
        indicator_id=ind_id,
        indicator_type=indicator_type,
        value=value,
        confidence=confidence,
        observation_count=observation_count,
        evidence_refs=sorted_refs,
        details=dict(details) if details else {},
    )


def _is_failure_event(event: Mapping[str, Any]) -> bool:
    if event.get("outcome") in ("failure", "denied"):
        return True
    return event["event_type"] in (
        "auth.login_failure",
        "authorization.denied",
        "request.malformed",
        "admin.auth_failure",
    )


def _is_admin_route(route: str | None) -> bool:
    if not route:
        return False
    lowered = route.strip().lower()
    return (
        lowered == "/admin"
        or lowered.startswith("/admin/")
        or "/admin/" in lowered
        or lowered.startswith("/wp-admin")
    )


def derive_indicators(bundle: EvidenceBundle) -> tuple[BehavioralIndicator, ...]:
    """Derive observable defensive indicators separating confirmed telemetry from heuristics."""
    if not isinstance(bundle, EvidenceBundle):
        raise ValueError("derive_indicators requires an EvidenceBundle.")

    indicators: list[BehavioralIndicator] = []

    routes_refs: dict[str, set[str]] = defaultdict(set)
    methods_refs: dict[str, set[str]] = defaultdict(set)
    status_refs: dict[str, set[str]] = defaultdict(set)

    source_total: dict[str, set[str]] = defaultdict(set)
    source_failures: dict[str, set[str]] = defaultdict(set)

    source_to_accounts: dict[str, dict[str, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    account_to_sources: dict[str, dict[str, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )

    admin_confirmed_refs: dict[str, set[str]] = defaultdict(set)
    admin_route_heuristic_refs: dict[str, set[str]] = defaultdict(set)

    # Session lifecycle tracking for KLY-RT-005 parity.
    auth_success_by_session: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    rotations_by_session: dict[str, list[datetime]] = defaultdict(list)
    invalidations_by_key: dict[str, set[str]] = defaultdict(set)

    for event in bundle.events:
        ev_id = event["event_id"]
        ev_type = event["event_type"]
        route = event.get("route")
        method = event.get("method")
        status_class = event.get("status_class")
        source_key = event.get("source_key")
        account_key = event.get("account_key")
        session_key = event.get("session_key")
        is_fail = _is_failure_event(event)

        if route:
            routes_refs[route].add(ev_id)
        if method:
            methods_refs[method.upper()].add(ev_id)
        if status_class:
            status_refs[status_class].add(ev_id)

        if _is_correlatable_key(source_key):
            assert source_key is not None
            source_total[source_key].add(ev_id)
            if is_fail:
                source_failures[source_key].add(ev_id)

        # Credential-stuffing / password-spraying & distributed account targeting heuristics.
        if (
            _is_correlatable_key(source_key)
            and _is_correlatable_key(account_key)
            and (
                is_fail
                or ev_type in ("auth.login_failure", "auth.password_reset", "admin.auth_failure")
            )
        ):
            assert source_key is not None and account_key is not None
            source_to_accounts[source_key][account_key].add(ev_id)
            account_to_sources[account_key][source_key].add(ev_id)

        # Admin endpoint targeting.
        if ev_type in ("admin.auth_failure", "admin.auth_success", "admin.action"):
            target = route or ev_type
            admin_confirmed_refs[target].add(ev_id)
        elif _is_admin_route(route) and is_fail:
            assert route is not None
            admin_route_heuristic_refs[route].add(ev_id)

        # Session lifecycle events.
        if ev_type in ("auth.login_success", "admin.auth_success") and _is_correlatable_key(
            session_key
        ):
            assert session_key is not None
            dt, _ = _parse_rfc3339(event["occurred_at"], "event.occurred_at")
            auth_success_by_session[session_key].append((dt, ev_id))
        elif ev_type == "session.rotated" and _is_correlatable_key(session_key):
            assert session_key is not None
            dt, _ = _parse_rfc3339(event["occurred_at"], "event.occurred_at")
            rotations_by_session[session_key].append(dt)
        elif ev_type == "session.invalidated":
            corr = (
                session_key
                if _is_correlatable_key(session_key)
                else (
                    account_key
                    if _is_correlatable_key(account_key)
                    else (source_key if _is_correlatable_key(source_key) else None)
                )
            )
            if corr is not None:
                invalidations_by_key[corr].add(ev_id)

    # 1. Targeted routes (confirmed telemetry observation).
    for route, refs in routes_refs.items():
        indicators.append(
            _make_indicator(
                indicator_type="targeted_route",
                value=route,
                confidence="confirmed",
                observation_count=len(refs),
                evidence_refs=refs,
                details={"is_heuristic": False},
            )
        )

    # 2. HTTP methods (confirmed telemetry observation).
    for method, refs in methods_refs.items():
        indicators.append(
            _make_indicator(
                indicator_type="http_method",
                value=method,
                confidence="confirmed",
                observation_count=len(refs),
                evidence_refs=refs,
                details={"is_heuristic": False},
            )
        )

    # 3. Status classes (confirmed telemetry observation).
    for status_class, refs in status_refs.items():
        indicators.append(
            _make_indicator(
                indicator_type="status_class",
                value=status_class,
                confidence="confirmed",
                observation_count=len(refs),
                evidence_refs=refs,
                details={"is_heuristic": False},
            )
        )

    # 4. Repeated failure rates per pseudonymous source_key (heuristic).
    for source_key, fail_refs in source_failures.items():
        fail_count = len(fail_refs)
        total_count = len(source_total[source_key])
        if fail_count >= 3 and total_count > 0:
            rate = fail_count / total_count
            if rate >= 0.5:
                confidence = "likely" if (fail_count >= 5 and rate >= 0.75) else "possible"
                indicators.append(
                    _make_indicator(
                        indicator_type="repeated_failure_rate",
                        value=f"{source_key}:rate={rate:.2f} ({fail_count}/{total_count})",
                        confidence=confidence,
                        observation_count=fail_count,
                        evidence_refs=fail_refs,
                        details={
                            "source_key": source_key,
                            "failure_count": fail_count,
                            "total_count": total_count,
                            "failure_rate": round(rate, 4),
                            "is_heuristic": True,
                        },
                    )
                )

    # 5. Distinct accounts targeted per source_key (credential stuffing / spraying heuristic).
    for source_key, acct_map in source_to_accounts.items():
        distinct_accounts = len(acct_map)
        if distinct_accounts >= 2:
            all_refs = {r for refs in acct_map.values() for r in refs}
            confidence = (
                "likely"
                if (distinct_accounts >= 3 and len(all_refs) >= 3)
                else "possible"
            )
            indicators.append(
                _make_indicator(
                    indicator_type="distinct_accounts_per_source",
                    value=f"{source_key}:distinct_accounts={distinct_accounts}",
                    confidence=confidence,
                    observation_count=len(all_refs),
                    evidence_refs=all_refs,
                    details={
                        "source_key": source_key,
                        "distinct_account_count": distinct_accounts,
                        "account_keys": sorted(acct_map.keys()),
                        "pattern": "credential_stuffing_or_spraying",
                        "is_heuristic": True,
                    },
                )
            )

    # 6. Distinct sources per account_key (distributed account targeting heuristic).
    for account_key, src_map in account_to_sources.items():
        distinct_sources = len(src_map)
        if distinct_sources >= 2:
            all_refs = {r for refs in src_map.values() for r in refs}
            confidence = "likely" if distinct_sources >= 3 else "possible"
            indicators.append(
                _make_indicator(
                    indicator_type="distinct_sources_per_account",
                    value=f"{account_key}:distinct_sources={distinct_sources}",
                    confidence=confidence,
                    observation_count=len(all_refs),
                    evidence_refs=all_refs,
                    details={
                        "account_key": account_key,
                        "distinct_source_count": distinct_sources,
                        "source_keys": sorted(src_map.keys()),
                        "pattern": "distributed_account_targeting",
                        "is_heuristic": True,
                    },
                )
            )

    # 7. Admin endpoint targeting.
    for target, refs in admin_confirmed_refs.items():
        indicators.append(
            _make_indicator(
                indicator_type="admin_endpoint_targeting",
                value=target,
                confidence="confirmed",
                observation_count=len(refs),
                evidence_refs=refs,
                details={"is_heuristic": False},
            )
        )
    for route, refs in admin_route_heuristic_refs.items():
        if route not in admin_confirmed_refs:
            indicators.append(
                _make_indicator(
                    indicator_type="admin_endpoint_targeting",
                    value=route,
                    confidence="possible",
                    observation_count=len(refs),
                    evidence_refs=refs,
                    details={"is_heuristic": True, "basis": "admin_route_prefix"},
                )
            )

    # 8. Session anomaly patterns (missing rotation after login, repeated invalidation, incident signal).
    for sess_key, auth_events in auth_success_by_session.items():
        rotations = rotations_by_session.get(sess_key, [])
        unrotated_refs: set[str] = set()
        for auth_dt, ev_id in auth_events:
            rotated = any(
                0.0 <= (rot_dt - auth_dt).total_seconds() <= SESSION_ROTATION_GRACE_SECONDS
                for rot_dt in rotations
            )
            if not rotated:
                unrotated_refs.add(ev_id)
        if unrotated_refs:
            indicators.append(
                _make_indicator(
                    indicator_type="session_anomaly_pattern",
                    value=f"missing_session_rotation:{sess_key}",
                    confidence="possible",
                    observation_count=len(unrotated_refs),
                    evidence_refs=unrotated_refs,
                    details={
                        "session_key": sess_key,
                        "pattern": "missing_post_auth_rotation",
                        "rotation_grace_seconds": SESSION_ROTATION_GRACE_SECONDS,
                        "is_heuristic": True,
                    },
                )
            )

    for corr_key, refs in invalidations_by_key.items():
        if len(refs) >= 2:
            confidence = "likely" if len(refs) >= 3 else "possible"
            indicators.append(
                _make_indicator(
                    indicator_type="session_anomaly_pattern",
                    value=f"repeated_session_invalidation:{corr_key}",
                    confidence=confidence,
                    observation_count=len(refs),
                    evidence_refs=refs,
                    details={
                        "correlation_key": corr_key,
                        "pattern": "repeated_session_invalidation",
                        "is_heuristic": True,
                    },
                )
            )

    # 9. Active rule IDs & incident-level session anomaly references.
    rule_refs: dict[str, set[str]] = defaultdict(set)
    rule_counts: dict[str, int] = defaultdict(int)
    session_incident_refs: set[str] = set()

    for incident in bundle.incidents:
        inc_id = incident["incident_id"]
        inc_rids = _incident_rule_ids(incident)
        ev_refs = _incident_event_refs(incident)
        for rid in inc_rids:
            rule_counts[rid] += 1
            rule_refs[rid].add(inc_id)
            rule_refs[rid].update(ev_refs)
        if (
            "KLY-RT-005" in inc_rids
            or incident.get("classification") == "session_anomaly"
        ):
            session_incident_refs.add(inc_id)
            session_incident_refs.update(ev_refs)

    if session_incident_refs:
        indicators.append(
            _make_indicator(
                indicator_type="session_anomaly_pattern",
                value="incident_session_anomaly",
                confidence="likely",
                observation_count=len(session_incident_refs),
                evidence_refs=session_incident_refs,
                details={"pattern": "runtime_incident_signal", "is_heuristic": False},
            )
        )

    for rid, refs in rule_refs.items():
        indicators.append(
            _make_indicator(
                indicator_type="active_rule_id",
                value=rid,
                confidence="confirmed",
                observation_count=rule_counts[rid],
                evidence_refs=refs,
                details={"is_heuristic": False},
            )
        )

    indicators.sort(
        key=lambda ind: (ind.indicator_type, -ind.observation_count, ind.value)
    )
    return tuple(indicators)


# ---------------------------------------------------------------------------
# 5. Sanitized Case Reports (JSON + Markdown)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DefensiveRecommendation:
    """Actionable defensive hardening guidance scoped strictly to user-owned systems."""

    recommendation_id: str
    category: str
    priority: str
    title: str
    action: str
    scope_note: str
    related_indicators: tuple[str, ...]
    related_rules: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "recommendation_id": self.recommendation_id,
            "category": self.category,
            "priority": self.priority,
            "title": self.title,
            "action": self.action,
            "scope_note": self.scope_note,
            "related_indicators": list(self.related_indicators),
            "related_rules": list(self.related_rules),
        }


@dataclass(frozen=True)
class CaseReport:
    """Deterministic, sanitized passive analysis case report."""

    schema_version: str
    case_id: str
    generated_at: str
    disclaimer: str
    attribution_disclaimer: str
    evidence_sha256: str
    bundle_sha256: str
    report_sha256: str
    integrity: dict[str, Any]
    executive_summary: dict[str, Any]
    clusters: tuple[ActivityCluster, ...]
    timeline: tuple[TimelineEntry, ...]
    indicators: tuple[BehavioralIndicator, ...]
    recommendations: tuple[DefensiveRecommendation, ...]
    coverage_boundaries: dict[str, Any]

    def verify_integrity(self) -> bool:
        return verify_case_report(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "case_id": self.case_id,
            "generated_at": self.generated_at,
            "disclaimer": self.disclaimer,
            "attribution_disclaimer": self.attribution_disclaimer,
            "evidence_sha256": self.evidence_sha256,
            "bundle_sha256": self.bundle_sha256,
            "report_sha256": self.report_sha256,
            "integrity": copy.deepcopy(self.integrity),
            "executive_summary": copy.deepcopy(self.executive_summary),
            "clusters": [c.to_dict() for c in self.clusters],
            "timeline": [t.to_dict() for t in self.timeline],
            "indicators": [i.to_dict() for i in self.indicators],
            "recommendations": [r.to_dict() for r in self.recommendations],
            "coverage_boundaries": copy.deepcopy(self.coverage_boundaries),
        }


def _build_recommendations(
    bundle: EvidenceBundle,
    timeline: Sequence[TimelineEntry],
    indicators: Sequence[BehavioralIndicator],
) -> tuple[DefensiveRecommendation, ...]:
    recs: list[DefensiveRecommendation] = []
    ind_by_type: dict[str, list[BehavioralIndicator]] = defaultdict(list)
    for ind in indicators:
        ind_by_type[ind.indicator_type].append(ind)

    observed_phases = {entry.phase for entry in timeline}
    observed_rules = {ind.value for ind in ind_by_type.get("active_rule_id", ())}
    observed_routes = [ind.value for ind in ind_by_type.get("targeted_route", ())[:5]]
    route_hint = (
        f" (observed routes: {', '.join(observed_routes)})" if observed_routes else ""
    )
    own_infra_note = (
        "Apply strictly within user-owned application, reverse-proxy, WAF, or "
        "firewall infrastructure; never probe or retaliate against external systems."
    )

    if (
        "authentication_pressure" in observed_phases
        or "KLY-RT-001" in observed_rules
        or ind_by_type.get("distinct_accounts_per_source")
        or ind_by_type.get("repeated_failure_rate")
    ):
        recs.append(
            DefensiveRecommendation(
                recommendation_id="rec-rate-limit-auth",
                category="rate_limiting_and_waf",
                priority="high",
                title="Enforce edge and application rate limiting on authentication endpoints",
                action=(
                    f"Configure sliding-window rate limits and progressive backoff at your "
                    f"WAF/reverse proxy and application layer{route_hint}. Review account "
                    f"lockout policies and MFA enforcement for affected accounts."
                ),
                scope_note=own_infra_note,
                related_indicators=tuple(
                    i.indicator_id
                    for i in (
                        ind_by_type.get("repeated_failure_rate", [])
                        + ind_by_type.get("distinct_accounts_per_source", [])
                    )
                ),
                related_rules=tuple(sorted(r for r in ("KLY-RT-001",) if r in observed_rules)),
            )
        )

    if ind_by_type.get("distinct_sources_per_account"):
        recs.append(
            DefensiveRecommendation(
                recommendation_id="rec-account-lockout-review",
                category="authentication_hardening",
                priority="high",
                title="Review account-level throttling and credential-abuse defenses",
                action=(
                    "Multiple pseudonymous source keys failed against the same account key(s). "
                    "Add per-account rate limits, step-up MFA challenges, and audit targeted "
                    "accounts for unauthorized logins or password-reset abuse."
                ),
                scope_note=own_infra_note,
                related_indicators=tuple(
                    i.indicator_id for i in ind_by_type["distinct_sources_per_account"]
                ),
                related_rules=tuple(sorted(r for r in ("KLY-RT-001",) if r in observed_rules)),
            )
        )

    if (
        "administrative_targeting" in observed_phases
        or "KLY-RT-003" in observed_rules
        or ind_by_type.get("admin_endpoint_targeting")
    ):
        recs.append(
            DefensiveRecommendation(
                recommendation_id="rec-admin-isolation",
                category="admin_isolation",
                priority="high",
                title="Restrict administrative routes to allowlisted networks and phishing-resistant MFA",
                action=(
                    "Isolate administrative login and action routes behind VPN, zero-trust "
                    "access proxy, or strict network allowlists on your own infrastructure, "
                    "enforce WebAuthn/FIDO2 MFA, and apply low failure thresholds."
                ),
                scope_note=own_infra_note,
                related_indicators=tuple(
                    i.indicator_id for i in ind_by_type.get("admin_endpoint_targeting", [])
                ),
                related_rules=tuple(sorted(r for r in ("KLY-RT-003",) if r in observed_rules)),
            )
        )

    if (
        "session_anomaly" in observed_phases
        or "KLY-RT-005" in observed_rules
        or ind_by_type.get("session_anomaly_pattern")
    ):
        recs.append(
            DefensiveRecommendation(
                recommendation_id="rec-session-rotation",
                category="session_management",
                priority="high",
                title="Verify mandatory session identifier rotation and lifecycle hygiene",
                action=(
                    "Ensure session identifiers are regenerated immediately on login and "
                    "privilege elevation (e.g., session_regenerate_id(true) or framework "
                    "equivalent), enforce Secure/HttpOnly/SameSite cookie flags, and inspect "
                    "repeated session invalidations for fixation or replay attempts."
                ),
                scope_note=own_infra_note,
                related_indicators=tuple(
                    i.indicator_id for i in ind_by_type.get("session_anomaly_pattern", [])
                ),
                related_rules=tuple(sorted(r for r in ("KLY-RT-005",) if r in observed_rules)),
            )
        )

    if "authorization_probing" in observed_phases or "KLY-RT-002" in observed_rules:
        recs.append(
            DefensiveRecommendation(
                recommendation_id="rec-authorization-audit",
                category="authorization_review",
                priority="medium",
                title="Audit RBAC/ABAC authorization enforcement on denied routes",
                action=(
                    f"Review server-side access-control checks for horizontal and vertical "
                    f"privilege boundaries{route_hint}, confirm default-deny policies, and "
                    f"verify whether repeated 403 denials stem from probing or stale clients."
                ),
                scope_note=own_infra_note,
                related_indicators=tuple(
                    i.indicator_id for i in ind_by_type.get("targeted_route", [])
                ),
                related_rules=tuple(sorted(r for r in ("KLY-RT-002",) if r in observed_rules)),
            )
        )

    has_malformed = any(e["event_type"] == "request.malformed" for e in bundle.events)
    if has_malformed or "KLY-RT-004" in observed_rules:
        recs.append(
            DefensiveRecommendation(
                recommendation_id="rec-input-validation",
                category="input_validation",
                priority="medium",
                title="Harden request schema validation and edge parser limits",
                action=(
                    "Enforce strict request schema validation, content-type checks, and "
                    "payload-size/rate limits at your API gateway or reverse proxy to reject "
                    "malformed or fuzzing-like traffic early."
                ),
                scope_note=own_infra_note,
                related_indicators=tuple(
                    i.indicator_id for i in ind_by_type.get("status_class", [])
                ),
                related_rules=tuple(sorted(r for r in ("KLY-RT-004",) if r in observed_rules)),
            )
        )

    if ind_by_type.get("repeated_failure_rate") or ind_by_type.get(
        "distinct_accounts_per_source"
    ):
        recs.append(
            DefensiveRecommendation(
                recommendation_id="rec-internal-denylist-review",
                category="infrastructure_denylist",
                priority="medium",
                title="Prepare reviewed temporary blocklist/throttle rules for user-owned edge infrastructure",
                action=(
                    "Where sustained abuse is corroborated in your own edge logs, map the "
                    "relevant pseudonymous source keys internally via your local keying "
                    "procedure to apply time-bounded WAF/firewall rate-limiting or denylisting. "
                    "Account for shared NAT gateways before applying hard blocks."
                ),
                scope_note=own_infra_note,
                related_indicators=tuple(
                    i.indicator_id
                    for i in (
                        ind_by_type.get("repeated_failure_rate", [])
                        + ind_by_type.get("distinct_accounts_per_source", [])
                    )
                ),
                related_rules=tuple(sorted(observed_rules)),
            )
        )

    if not recs:
        recs.append(
            DefensiveRecommendation(
                recommendation_id="rec-baseline-retention",
                category="telemetry_hygiene",
                priority="low",
                title="Maintain bounded telemetry retention and baseline rule verification",
                action=(
                    "No high-pressure abuse heuristics were triggered in the preserved bundle. "
                    "Retain the evidence digest within your configured retention window and "
                    "verify runtime rule coverage for authentication, authorization, and session flows."
                ),
                scope_note=own_infra_note,
                related_indicators=(),
                related_rules=tuple(sorted(observed_rules)),
            )
        )

    priority_rank = {"high": 0, "medium": 1, "low": 2}
    recs.sort(key=lambda r: (priority_rank.get(r.priority, 9), r.recommendation_id))
    return tuple(recs)


def _compute_report_sha256(report_body_without_hash: Mapping[str, Any]) -> str:
    return _sha256_canonical(report_body_without_hash)


def build_case_report(
    bundle: EvidenceBundle,
    *,
    case_id: str | None = None,
    generated_at: str | None = None,
    window_seconds: int = DEFAULT_CLUSTER_WINDOW_SECONDS,
) -> CaseReport:
    """Build a deterministic, sanitized passive analysis ``CaseReport``."""
    if not isinstance(bundle, EvidenceBundle):
        raise ValueError("build_case_report requires an EvidenceBundle.")
    if not bundle.verify_integrity():
        raise ValueError("EvidenceBundle failed SHA-256 integrity verification.")

    counter = [0]
    if case_id is None:
        resolved_case_id = f"case-{bundle.evidence_sha256[:12]}"
    else:
        resolved_case_id = _validate_non_empty_str(case_id, "case_id", counter)

    if generated_at is None:
        resolved_generated_at = bundle.preserved_at
    else:
        _, resolved_generated_at = _parse_rfc3339(generated_at, "generated_at")

    timeline = reconstruct_timeline(bundle)
    clusters = group_related_activity(bundle, window_seconds=window_seconds)
    indicators = derive_indicators(bundle)
    recommendations = _build_recommendations(bundle, timeline, indicators)

    app_ids = sorted(
        {
            *(e["application_id"] for e in bundle.events),
            *(inc["application_id"] for inc in bundle.incidents),
        }
    )
    first_seen = timeline[0].occurred_at if timeline else None
    last_seen = timeline[-1].occurred_at if timeline else None
    observed_phases = [p for p in VALID_PHASES if any(t.phase == p for t in timeline)]

    highest_risk_band: str | None = None
    for inc in bundle.incidents:
        band = inc["risk"]["band"]
        if (
            highest_risk_band is None
            or _RISK_BAND_RANK[band] > _RISK_BAND_RANK[highest_risk_band]
        ):
            highest_risk_band = band

    confirmed_indicator_count = sum(
        1 for i in indicators if i.confidence == "confirmed"
    )
    heuristic_indicator_count = sum(
        1 for i in indicators if i.details.get("is_heuristic") is True
    )

    summary_text = (
        f"Preserved {bundle.event_count} runtime event(s) and {bundle.incident_count} "
        f"incident(s) across {len(app_ids)} application(s), grouped into "
        f"{len(clusters)} pseudonymous behavioral cluster(s) with "
        f"{len(indicators)} derived indicator(s) "
        f"({confirmed_indicator_count} confirmed telemetry, "
        f"{heuristic_indicator_count} behavioral heuristic)."
    )

    integrity = {
        "preserved_at": bundle.preserved_at,
        "record_count": bundle.record_count,
        "event_count": bundle.event_count,
        "incident_count": bundle.incident_count,
        "truncated": bundle.truncated,
        "truncated_events": bundle.truncated_events,
        "truncated_incidents": bundle.truncated_incidents,
        "redactions_applied": bundle.redactions_applied,
        "evidence_sha256": bundle.evidence_sha256,
        "bundle_sha256": bundle.bundle_sha256,
    }

    executive_summary = {
        "application_ids": app_ids,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "event_count": bundle.event_count,
        "incident_count": bundle.incident_count,
        "cluster_count": len(clusters),
        "timeline_entry_count": len(timeline),
        "indicator_count": len(indicators),
        "confirmed_indicator_count": confirmed_indicator_count,
        "heuristic_indicator_count": heuristic_indicator_count,
        "observed_phases": observed_phases,
        "highest_risk_band": highest_risk_band,
        "summary": summary_text,
    }

    coverage_boundaries = {
        "analysis_mode": "passive_defensive_local_only",
        "network_calls_performed": False,
        "external_scanning_or_retaliation": False,
        "real_world_attribution_claimed": False,
        "confirmed_vs_heuristic_separated": True,
        "evidence_caps": {
            "max_events": MAX_EVENTS,
            "max_incidents": MAX_INCIDENTS,
            "truncated": bundle.truncated,
        },
    }

    report_body = {
        "schema_version": ANALYSIS_SCHEMA_VERSION,
        "case_id": resolved_case_id,
        "generated_at": resolved_generated_at,
        "disclaimer": PASSIVE_DISCLAIMER,
        "attribution_disclaimer": PSEUDONYMOUS_ATTRIBUTION_NOTE,
        "evidence_sha256": bundle.evidence_sha256,
        "bundle_sha256": bundle.bundle_sha256,
        "integrity": integrity,
        "executive_summary": executive_summary,
        "clusters": [c.to_dict() for c in clusters],
        "timeline": [t.to_dict() for t in timeline],
        "indicators": [i.to_dict() for i in indicators],
        "recommendations": [r.to_dict() for r in recommendations],
        "coverage_boundaries": coverage_boundaries,
    }
    report_sha256 = _compute_report_sha256(report_body)

    return CaseReport(
        schema_version=ANALYSIS_SCHEMA_VERSION,
        case_id=resolved_case_id,
        generated_at=resolved_generated_at,
        disclaimer=PASSIVE_DISCLAIMER,
        attribution_disclaimer=PSEUDONYMOUS_ATTRIBUTION_NOTE,
        evidence_sha256=bundle.evidence_sha256,
        bundle_sha256=bundle.bundle_sha256,
        report_sha256=report_sha256,
        integrity=integrity,
        executive_summary=executive_summary,
        clusters=clusters,
        timeline=timeline,
        indicators=indicators,
        recommendations=recommendations,
        coverage_boundaries=coverage_boundaries,
    )


def verify_case_report(report: CaseReport) -> bool:
    """Verify the end-to-end SHA-256 integrity digest of a ``CaseReport``."""
    if not isinstance(report, CaseReport):
        return False
    doc = report.to_dict()
    claimed_sha = doc.pop("report_sha256", None)
    if not isinstance(claimed_sha, str):
        return False
    try:
        expected_sha = _compute_report_sha256(doc)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(claimed_sha, expected_sha)


def export_case_report_json(report: CaseReport, *, indent: int = 2) -> str:
    """Export a ``CaseReport`` as deterministic, defense-in-depth sanitized JSON."""
    if not isinstance(report, CaseReport):
        raise ValueError("export_case_report_json requires a CaseReport.")
    counter = [0]
    sanitized_doc = _sanitize_value(report.to_dict(), counter=counter, depth=0)
    return json.dumps(
        sanitized_doc,
        indent=indent,
        sort_keys=True,
        ensure_ascii=True,
        allow_nan=False,
    )


def _md_cell(value: object) -> str:
    if value is None:
        return "-"
    counter = [0]
    text = _sanitize_string(str(value), counter=counter, single_line=True)
    return text.replace("|", "\\|").replace("`", "'")


def render_case_report_markdown(report: CaseReport) -> str:
    """Render a ``CaseReport`` as deterministic, sanitized Markdown."""
    if not isinstance(report, CaseReport):
        raise ValueError("render_case_report_markdown requires a CaseReport.")

    lines: list[str] = [
        f"# Klyvex Shield Back to Sender Case Report: `{_md_cell(report.case_id)}`",
        "",
        f"> **Disclaimer:** {_md_cell(report.disclaimer)}",
        ">",
        f"> **Attribution Boundary:** {_md_cell(report.attribution_disclaimer)}",
        "",
        "## Integrity & Chain of Custody",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Case ID | `{_md_cell(report.case_id)}` |",
        f"| Generated At | `{_md_cell(report.generated_at)}` |",
        f"| Preserved At | `{_md_cell(report.integrity.get('preserved_at'))}` |",
        f"| Record Count | `{report.integrity.get('record_count', 0)}` "
        f"(events: `{report.integrity.get('event_count', 0)}`, "
        f"incidents: `{report.integrity.get('incident_count', 0)}`) |",
        f"| Truncated | `{report.integrity.get('truncated', False)}` |",
        f"| Redactions Applied | `{report.integrity.get('redactions_applied', 0)}` |",
        f"| Evidence SHA-256 | `{_md_cell(report.evidence_sha256)}` |",
        f"| Bundle SHA-256 | `{_md_cell(report.bundle_sha256)}` |",
        f"| Report SHA-256 | `{_md_cell(report.report_sha256)}` |",
        "",
        "## Executive Summary",
        "",
        _md_cell(report.executive_summary.get("summary", "")),
        "",
        f"- **Applications:** {', '.join(f'`{_md_cell(a)}`' for a in report.executive_summary.get('application_ids', ())) or 'None'}",
        f"- **Time Window:** `{_md_cell(report.executive_summary.get('first_seen'))}` to `{_md_cell(report.executive_summary.get('last_seen'))}`",
        f"- **Observed Phases:** {', '.join(f'`{_md_cell(p)}`' for p in report.executive_summary.get('observed_phases', ())) or 'None'}",
        f"- **Highest Risk Band:** `{_md_cell(report.executive_summary.get('highest_risk_band'))}`",
        "",
        "## Pseudonymous Activity Clusters",
        "",
    ]

    if not report.clusters:
        lines.append("No activity clusters recorded.")
        lines.append("")
    else:
        for cluster in report.clusters:
            lines.extend(
                [
                    f"### `{_md_cell(cluster.cluster_id)}` ({_md_cell(cluster.grouping_label)})",
                    "",
                    f"- **Application:** `{_md_cell(cluster.application_id)}`",
                    f"- **Window:** `{_md_cell(cluster.first_seen)}` to `{_md_cell(cluster.last_seen)}` (`{cluster.duration_seconds}s`)",
                    f"- **Records:** `{cluster.event_count}` event(s), `{cluster.incident_count}` incident(s)",
                    f"- **Linking Dimensions:** {', '.join(f'`{_md_cell(d)}`' for d in cluster.linking_dimensions) or 'None'}",
                    f"- **Pseudonymous Source Keys:** {', '.join(f'`{_md_cell(k)}`' for k in cluster.source_keys) or 'None'}",
                    f"- **Pseudonymous Account Keys:** {', '.join(f'`{_md_cell(k)}`' for k in cluster.account_keys) or 'None'}",
                    f"- **Pseudonymous Session Keys:** {', '.join(f'`{_md_cell(k)}`' for k in cluster.session_keys) or 'None'}",
                    f"- **Routes:** {', '.join(f'`{_md_cell(r)}`' for r in cluster.routes) or 'None'}",
                    f"- **Phases:** {', '.join(f'`{_md_cell(p)}`' for p in cluster.phases) or 'None'}",
                    f"- **Active Rule IDs:** {', '.join(f'`{_md_cell(r)}`' for r in cluster.rule_ids) or 'None'}",
                    "",
                ]
            )

    lines.extend(
        [
            "## Reconstructed Timeline",
            "",
        ]
    )
    if not report.timeline:
        lines.append("No timeline entries recorded.")
        lines.append("")
    else:
        lines.extend(
            [
                "| # | Timestamp (UTC) | Elapsed (s) | Phase | Type | Event Ref | Summary |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for entry in report.timeline:
            lines.append(
                f"| {entry.sequence} | `{_md_cell(entry.occurred_at)}` | "
                f"`+{entry.elapsed_seconds}s` | `{_md_cell(entry.phase)}` | "
                f"`{_md_cell(entry.entry_type)}` | `{_md_cell(entry.event_ref)}` | "
                f"{_md_cell(entry.summary)} |"
            )
        lines.append("")

    lines.extend(
        [
            "## Derived Behavioral Indicators",
            "",
        ]
    )
    if not report.indicators:
        lines.append("No indicators derived.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Type | Value | Confidence | Basis | Observations | Evidence Refs |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for ind in report.indicators:
            basis = "heuristic" if ind.details.get("is_heuristic") else "confirmed_telemetry"
            refs_display = ", ".join(f"`{_md_cell(r)}`" for r in ind.evidence_refs[:5])
            if len(ind.evidence_refs) > 5:
                refs_display += f" (+{len(ind.evidence_refs) - 5} more)"
            lines.append(
                f"| `{_md_cell(ind.indicator_type)}` | `{_md_cell(ind.value)}` | "
                f"`{_md_cell(ind.confidence)}` | `{basis}` | "
                f"`{ind.observation_count}` | {refs_display or '-'} |"
            )
        lines.append("")

    lines.extend(
        [
            "## Defensive Hardening Recommendations",
            "",
        ]
    )
    for rec in report.recommendations:
        lines.extend(
            [
                f"- **[{_md_cell(rec.priority.upper())}] {_md_cell(rec.title)}** (`{_md_cell(rec.category)}`)",
                f"  - Action: {_md_cell(rec.action)}",
                f"  - Scope: {_md_cell(rec.scope_note)}",
            ]
        )
    lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 6. Optional Authorized Replay Planner (Strictly Offline / Dry-Run Only)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthorizationAttestation:
    """Explicit opt-in authorization proof for offline local/staging replay planning."""

    environment_id: str
    owner: str
    scope_allowlist: tuple[str, ...]
    expires_at: str
    explicit_consent: bool = False
    justification: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.scope_allowlist, (str, bytes)):
            raise ValueError(
                "scope_allowlist must be a sequence of host/origin strings, not a bare string."
            )
        if not isinstance(self.scope_allowlist, tuple):
            object.__setattr__(self, "scope_allowlist", tuple(self.scope_allowlist))


@dataclass(frozen=True)
class ReplayStep:
    """Single sanitized synthetic regression step in an offline replay plan."""

    step_index: int
    offset_seconds: float
    event_type: str
    method: str
    route: str
    expected_status_class: str | None
    expected_outcome: str | None
    synthetic_source_key: str | None
    synthetic_account_key: str | None
    synthetic_session_key: str | None
    source_event_ref: str
    synthetic_event: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "offset_seconds": self.offset_seconds,
            "event_type": self.event_type,
            "method": self.method,
            "route": self.route,
            "expected_status_class": self.expected_status_class,
            "expected_outcome": self.expected_outcome,
            "synthetic_source_key": self.synthetic_source_key,
            "synthetic_account_key": self.synthetic_account_key,
            "synthetic_session_key": self.synthetic_session_key,
            "source_event_ref": self.source_event_ref,
            "synthetic_event": copy.deepcopy(self.synthetic_event),
        }


@dataclass(frozen=True)
class AuthorizedReplayPlan:
    """Deterministic, strictly offline dry-run replay plan for authorized testing."""

    schema_version: str
    plan_id: str
    mode: str
    network_execution_enabled: bool
    disclaimer: str
    environment_id: str
    owner: str
    target_base_url: str
    attestation_expires_at: str
    source_evidence_sha256: str
    step_count: int
    truncated: bool
    steps: tuple[ReplayStep, ...]
    plan_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "plan_id": self.plan_id,
            "mode": self.mode,
            "network_execution_enabled": self.network_execution_enabled,
            "disclaimer": self.disclaimer,
            "environment_id": self.environment_id,
            "owner": self.owner,
            "target_base_url": self.target_base_url,
            "attestation_expires_at": self.attestation_expires_at,
            "source_evidence_sha256": self.source_evidence_sha256,
            "step_count": self.step_count,
            "truncated": self.truncated,
            "steps": [s.to_dict() for s in self.steps],
            "plan_sha256": self.plan_sha256,
        }


def _is_private_or_local_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Allow ONLY loopback or RFC1918/ULA private IPs; reject public, link-local, metadata, unspecified."""
    if ip_obj.is_loopback:
        return True
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local or ip_obj.is_reserved:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        rfc1918 = (
            ipaddress.IPv4Network("10.0.0.0/8"),
            ipaddress.IPv4Network("172.16.0.0/12"),
            ipaddress.IPv4Network("192.168.0.0/16"),
        )
        return any(ip_obj in net for net in rfc1918)
    # IPv6 Unique Local Addresses (fc00::/7) only.
    return ip_obj in ipaddress.IPv6Network("fc00::/7")


def _is_authorized_local_or_staging_host(host: str) -> bool:
    """Strictly offline lexical/IP check allowing only local, loopback, private, or reserved local/staging hosts."""
    if not host or "*" in host or "?" in host or any(ch.isspace() for ch in host):
        return False
    normalized = host.strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if not normalized:
        return False

    try:
        ip_obj = ipaddress.ip_address(normalized)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        return _is_private_or_local_ip(ip_obj)

    # Validate strict ASCII hostname labels to reject malformed/punycode spoofing.
    labels = normalized.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        return False

    if normalized == "localhost":
        return True
    return any(normalized.endswith(suffix) for suffix in _ALLOWED_LOCAL_SUFFIXES)


def _canonicalize_host(host: str) -> str:
    normalized = host.strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    if normalized.endswith("."):
        normalized = normalized[:-1]
    try:
        return str(ipaddress.ip_address(normalized))
    except ValueError:
        return normalized


def _parse_allowlist_entry(entry: str) -> tuple[str | None, str, int | None]:
    """Parse an allowlist host or origin entry, failing closed on wildcards or external hosts."""
    if not isinstance(entry, str) or not entry.strip():
        raise ValueError("scope_allowlist entries must be non-empty strings.")
    if "*" in entry or "?" in entry or any(ch.isspace() for ch in entry):
        raise ValueError(f"Wildcards and whitespace are forbidden in scope_allowlist: {entry!r}")

    text = entry.strip()
    if "://" in text:
        parsed = urlsplit(text)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported scheme in scope_allowlist: {entry!r}")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Credentials are forbidden in scope_allowlist entries.")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError(
                "scope_allowlist origin entries must not contain paths, queries, or fragments."
            )
        host = _canonicalize_host(parsed.hostname or "")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid port in scope_allowlist entry: {entry!r}") from exc
        if not _is_authorized_local_or_staging_host(host):
            raise PermissionError(
                f"scope_allowlist entry targets a forbidden external or non-local host: {host!r}"
            )
        effective_port = port if port is not None else (443 if parsed.scheme.lower() == "https" else 80)
        return parsed.scheme.lower(), host, effective_port

    # Bare IPv4 or IPv6 literal (e.g., "127.0.0.1", "::1", "fd00::1").
    bare_candidate = text[1:-1] if (text.startswith("[") and text.endswith("]")) else text
    try:
        ip_obj = ipaddress.ip_address(bare_candidate)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        canonical_ip = str(ip_obj)
        if not _is_private_or_local_ip(ip_obj):
            raise PermissionError(
                f"scope_allowlist entry targets a forbidden external or non-local host: {canonical_ip!r}"
            )
        return None, canonical_ip, None

    # Bare host (optionally [ipv6]:port or host:port).
    parsed = urlsplit(f"http://{text}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials are forbidden in scope_allowlist entries.")
    if parsed.path or parsed.query or parsed.fragment:
        raise ValueError(f"Invalid host entry in scope_allowlist: {entry!r}")
    host = _canonicalize_host(parsed.hostname or "")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in scope_allowlist entry: {entry!r}") from exc
    if not _is_authorized_local_or_staging_host(host):
        raise PermissionError(
            f"scope_allowlist entry targets a forbidden external or non-local host: {host!r}"
        )
    return None, host, port


def _parse_target_base_url(target_base_url: str) -> tuple[str, str, int, str]:
    if not isinstance(target_base_url, str) or not target_base_url.strip():
        raise ValueError("target_base_url must be a non-empty http(s) URL.")
    if (
        "*" in target_base_url
        or "?" in target_base_url
        or "\\" in target_base_url
        or any(ch.isspace() for ch in target_base_url)
    ):
        raise ValueError(
            "target_base_url must not contain wildcards, backslashes, queries, or whitespace."
        )

    parsed = urlsplit(target_base_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("target_base_url must use http:// or https://.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("target_base_url must not contain embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("target_base_url must not contain query or fragment components.")
    if ".." in parsed.path or "%2e" in parsed.path.lower():
        raise ValueError("target_base_url must not contain path traversal segments.")

    host = _canonicalize_host(parsed.hostname or "")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("target_base_url contains an invalid port.") from exc

    if not _is_authorized_local_or_staging_host(host):
        raise PermissionError(
            f"Refusing to plan replay against external or non-local host: {host!r}"
        )

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    host_display = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = (
        f"{host_display}:{effective_port}"
        if effective_port != default_port
        else host_display
    )
    path = parsed.path.rstrip("/")
    normalized_url = f"{scheme}://{netloc}{path}"
    return scheme, host, effective_port, normalized_url


def validate_authorization_attestation(
    attestation: AuthorizationAttestation | None,
    target_base_url: str,
    *,
    now: str | datetime | None = None,
) -> tuple[str, str]:
    """Fail-closed validation of replay authorization attestation and target scope.

    Returns ``(normalized_target_base_url, normalized_expires_at)``.
    """
    if attestation is None or not isinstance(attestation, AuthorizationAttestation):
        raise PermissionError(
            "Authorized replay requires an explicit AuthorizationAttestation."
        )
    if attestation.explicit_consent is not True:
        raise PermissionError(
            "Authorized replay requires explicit_consent=True."
        )
    if (
        not isinstance(attestation.environment_id, str)
        or not attestation.environment_id.strip()
        or "*" in attestation.environment_id
    ):
        raise ValueError(
            "AuthorizationAttestation.environment_id must be a non-empty string without wildcards."
        )
    if not isinstance(attestation.owner, str) or not attestation.owner.strip():
        raise ValueError("AuthorizationAttestation.owner must be a non-empty string.")

    expires_dt, normalized_expires = _parse_rfc3339(
        attestation.expires_at, "AuthorizationAttestation.expires_at"
    )

    if now is None:
        now_dt = datetime.now(timezone.utc)
    elif isinstance(now, datetime):
        if now.tzinfo is None:
            raise ValueError("now datetime must be timezone-aware.")
        now_dt = now.astimezone(timezone.utc)
    else:
        now_dt, _ = _parse_rfc3339(now, "now")

    if expires_dt <= now_dt:
        raise PermissionError(
            f"AuthorizationAttestation expired at {normalized_expires}."
        )

    if not attestation.scope_allowlist:
        raise ValueError("AuthorizationAttestation.scope_allowlist must not be empty.")

    parsed_allowlist = [
        _parse_allowlist_entry(item) for item in attestation.scope_allowlist
    ]
    t_scheme, t_host, t_port, normalized_url = _parse_target_base_url(target_base_url)

    matched = False
    for a_scheme, a_host, a_port in parsed_allowlist:
        if a_host != t_host:
            continue
        if a_scheme is not None and a_scheme != t_scheme:
            continue
        if a_port is not None and a_port != t_port:
            continue
        matched = True
        break

    if not matched:
        raise PermissionError(
            f"Target {normalized_url!r} is not permitted by AuthorizationAttestation.scope_allowlist."
        )

    return normalized_url, normalized_expires


def _sanitize_replay_route(route: str | None) -> str:
    if not route or not route.strip():
        return "/"
    counter = [0]
    clean = _sanitize_string(route.strip(), counter=counter, single_line=True)
    # Strip any accidental scheme/host prefix and query string for safe synthetic replay.
    parsed = urlsplit(clean)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def build_authorized_replay_plan(
    bundle: EvidenceBundle,
    *,
    attestation: AuthorizationAttestation | None,
    target_base_url: str,
    now: str | datetime | None = None,
    max_steps: int = MAX_REPLAY_STEPS,
) -> AuthorizedReplayPlan:
    """Build a strictly offline dry-run replay plan for an authorized local/staging runtime.

    NEVER performs network I/O. Fails closed on missing consent, expired attestation,
    wildcards, external/public targets, or non-allowlisted targets.
    """
    if not isinstance(bundle, EvidenceBundle):
        raise ValueError("build_authorized_replay_plan requires an EvidenceBundle.")
    if not bundle.verify_integrity():
        raise ValueError("EvidenceBundle failed SHA-256 integrity verification.")
    cap_steps = _validate_positive_cap(max_steps, MAX_EVENTS, "max_steps")

    normalized_url, normalized_expires = validate_authorization_attestation(
        attestation, target_base_url, now=now
    )
    assert attestation is not None

    counter = [0]
    clean_env_id = _validate_non_empty_str(
        attestation.environment_id, "environment_id", counter
    )
    clean_owner = _validate_non_empty_str(attestation.owner, "owner", counter)

    sorted_events: list[tuple[datetime, str, int, dict[str, Any]]] = []
    for idx, ev in enumerate(bundle.events):
        dt, _ = _parse_rfc3339(ev["occurred_at"], "event.occurred_at")
        sorted_events.append((dt, ev["event_id"], idx, ev))
    sorted_events.sort(key=lambda item: (item[0], item[1], item[2]))

    truncated = len(sorted_events) > cap_steps
    selected = sorted_events[:cap_steps]

    # Deterministically remap production pseudonymous keys to isolated synthetic replay keys.
    source_alias: dict[str, str] = {}
    account_alias: dict[str, str] = {}
    session_alias: dict[str, str] = {}

    def _alias(mapping: dict[str, str], prefix: str, raw_key: str | None) -> str | None:
        if not _is_correlatable_key(raw_key):
            return None
        assert raw_key is not None
        if raw_key not in mapping:
            mapping[raw_key] = f"{prefix}_{len(mapping) + 1:03d}"
        return mapping[raw_key]

    steps: list[ReplayStep] = []
    first_dt = selected[0][0] if selected else None

    for step_idx, (dt, ev_id, _, ev) in enumerate(selected, start=1):
        assert first_dt is not None
        offset = round((dt - first_dt).total_seconds(), 3)
        method = (ev.get("method") or "GET").upper()
        route = _sanitize_replay_route(ev.get("route"))
        syn_src = _alias(source_alias, "replay_src", ev.get("source_key"))
        syn_acct = _alias(account_alias, "replay_acct", ev.get("account_key"))
        syn_sess = _alias(session_alias, "replay_sess", ev.get("session_key"))

        synthetic_event: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "event_id": f"replay-evt-{step_idx:04d}",
            "event_version": ev["event_version"],
            "event_type": ev["event_type"],
            "occurred_at": ev["occurred_at"],
            "application_id": f"replay:{clean_env_id}",
            "source_key": syn_src,
            "account_key": syn_acct,
            "session_key": syn_sess,
            "route": route,
            "method": method,
            "status_class": ev.get("status_class"),
            "outcome": ev.get("outcome"),
            "features": {
                "synthetic_replay": True,
                "offset_seconds": offset,
            },
            "metadata": {
                "dry_run_only": True,
                "environment_id": clean_env_id,
                "source_event_ref": ev_id,
            },
        }

        steps.append(
            ReplayStep(
                step_index=step_idx,
                offset_seconds=offset,
                event_type=ev["event_type"],
                method=method,
                route=route,
                expected_status_class=ev.get("status_class"),
                expected_outcome=ev.get("outcome"),
                synthetic_source_key=syn_src,
                synthetic_account_key=syn_acct,
                synthetic_session_key=syn_sess,
                source_event_ref=ev_id,
                synthetic_event=synthetic_event,
            )
        )

    plan_core = {
        "schema_version": ANALYSIS_SCHEMA_VERSION,
        "mode": "offline_dry_run",
        "network_execution_enabled": False,
        "environment_id": clean_env_id,
        "owner": clean_owner,
        "target_base_url": normalized_url,
        "attestation_expires_at": normalized_expires,
        "source_evidence_sha256": bundle.evidence_sha256,
        "step_count": len(steps),
        "truncated": truncated,
        "steps": [s.to_dict() for s in steps],
    }
    plan_sha256 = _sha256_canonical(plan_core)
    plan_id = f"replay-{plan_sha256[:12]}"

    return AuthorizedReplayPlan(
        schema_version=ANALYSIS_SCHEMA_VERSION,
        plan_id=plan_id,
        mode="offline_dry_run",
        network_execution_enabled=False,
        disclaimer=REPLAY_DISCLAIMER,
        environment_id=clean_env_id,
        owner=clean_owner,
        target_base_url=normalized_url,
        attestation_expires_at=normalized_expires,
        source_evidence_sha256=bundle.evidence_sha256,
        step_count=len(steps),
        truncated=truncated,
        steps=tuple(steps),
        plan_sha256=plan_sha256,
    )


__all__ = [
    "ANALYSIS_SCHEMA_VERSION",
    "DEFAULT_CLUSTER_WINDOW_SECONDS",
    "MAX_CLUSTER_WINDOW_SECONDS",
    "MAX_EVENTS",
    "MAX_INCIDENTS",
    "MAX_METADATA_DEPTH",
    "MAX_REPLAY_STEPS",
    "PASSIVE_DISCLAIMER",
    "PSEUDONYMOUS_ATTRIBUTION_NOTE",
    "REPLAY_DISCLAIMER",
    "SCHEMA_VERSION",
    "VALID_EVENT_TYPES",
    "VALID_PHASES",
    "ActivityCluster",
    "AuthorizationAttestation",
    "AuthorizedReplayPlan",
    "BehavioralIndicator",
    "CaseReport",
    "DefensiveRecommendation",
    "EvidenceBundle",
    "ReplayStep",
    "TimelineEntry",
    "build_authorized_replay_plan",
    "build_case_report",
    "classify_event_phase",
    "derive_indicators",
    "export_case_report_json",
    "group_related_activity",
    "preserve_evidence",
    "reconstruct_timeline",
    "render_case_report_markdown",
    "validate_authorization_attestation",
    "verify_case_report",
    "verify_evidence_bundle",
]
