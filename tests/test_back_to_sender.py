# SPDX-License-Identifier: MPL-2.0
"""Comprehensive unit tests for passive Back to Sender defensive analysis."""

from __future__ import annotations

import ast
import json
import unittest
from pathlib import Path
from typing import Any

from codeguard import back_to_sender as bts
from codeguard.back_to_sender import (
    MAX_EVENTS,
    MAX_INCIDENTS,
    PASSIVE_DISCLAIMER,
    PSEUDONYMOUS_ATTRIBUTION_NOTE,
    AuthorizationAttestation,
    build_authorized_replay_plan,
    build_case_report,
    derive_indicators,
    export_case_report_json,
    group_related_activity,
    preserve_evidence,
    reconstruct_timeline,
    render_case_report_markdown,
    verify_case_report,
    verify_evidence_bundle,
)

ROOT = Path(__file__).resolve().parents[1]


def _make_event(
    event_id: str,
    event_type: str = "auth.login_failure",
    occurred_at: str = "2026-06-01T10:00:00Z",
    *,
    application_id: str = "demo-app",
    source_key: str | None = "src_alpha",
    account_key: str | None = "acct_001",
    session_key: str | None = None,
    route: str | None = "/login",
    method: str | None = "POST",
    status_class: str | None = "4xx",
    outcome: str | None = "failure",
    features: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": "0.1.0",
        "event_id": event_id,
        "event_version": "1",
        "event_type": event_type,
        "occurred_at": occurred_at,
        "application_id": application_id,
        "source_key": source_key,
        "account_key": account_key,
        "session_key": session_key,
        "route": route,
        "method": method,
        "status_class": status_class,
        "outcome": outcome,
        "features": {} if features is None else features,
    }
    if metadata is not None:
        doc["metadata"] = metadata
    if extra:
        doc.update(extra)
    return doc


def _make_incident(
    incident_id: str = "inc-001",
    *,
    application_id: str = "demo-app",
    title: str = "Repeated authentication failures",
    status: str = "open",
    classification: str = "authentication_abuse",
    confidence: str = "likely",
    score: float = 35.0,
    band: str = "high",
    rule_ids: list[str] | None = None,
    evidence_refs: list[str] | None = None,
    timeline: list[dict[str, Any]] | None = None,
    recommended_actions: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
    created_at: str = "2026-06-01T10:01:00Z",
    updated_at: str = "2026-06-01T10:01:05Z",
) -> dict[str, Any]:
    rids = ["KLY-RT-001"] if rule_ids is None else rule_ids
    refs = ["evt-1", "evt-2"] if evidence_refs is None else evidence_refs
    tl = (
        [
            {
                "occurred_at": "2026-06-01T10:01:00Z",
                "type": "incident.triggered",
                "summary": "Threshold exceeded for KLY-RT-001",
                "event_ref": refs[0] if refs else None,
            }
        ]
        if timeline is None
        else timeline
    )
    doc: dict[str, Any] = {
        "schema_version": "0.1.0",
        "incident_id": incident_id,
        "application_id": application_id,
        "title": title,
        "status": status,
        "classification": classification,
        "confidence": confidence,
        "risk": {
            "schema_version": "0.1.0",
            "score": score,
            "band": band,
            "contributions": [
                {
                    "rule_id": rids[0] if rids else "KLY-RT-001",
                    "rule_version": "0.1.0",
                    "value": score,
                    "reason": "Window threshold exceeded for correlated login failures",
                    "evidence_refs": refs,
                }
            ],
            "calculated_at": created_at,
            "model_version": "0.1.0",
        },
        "rule_ids": rids,
        "evidence_refs": refs,
        "timeline": tl,
        "created_at": created_at,
        "updated_at": updated_at,
    }
    if recommended_actions is not None:
        doc["recommended_actions"] = recommended_actions
    if metadata is not None:
        doc["metadata"] = metadata
    return doc


class TestPassiveModuleSafety(unittest.TestCase):
    """Verify the analysis module itself never imports live networking libraries."""

    def test_no_live_network_imports(self) -> None:
        source_path = ROOT / "codeguard" / "back_to_sender.py"
        tree = ast.parse(source_path.read_text(encoding="utf-8"))
        forbidden = {
            "socket",
            "http",
            "http.client",
            "urllib.request",
            "requests",
            "httpx",
            "aiohttp",
            "subprocess",
            "ftplib",
            "smtplib",
            "telnetlib",
        }
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        overlap = imported & forbidden
        self.assertEqual(overlap, set(), f"Forbidden live-network imports found: {overlap}")


class TestEvidencePreservationAndRedaction(unittest.TestCase):
    def test_preserve_and_verify_deterministic_digests(self) -> None:
        events = [
            _make_event("evt-1", occurred_at="2026-06-01T10:00:00Z"),
            _make_event("evt-2", occurred_at="2026-06-01T10:00:10Z"),
        ]
        incidents = [_make_incident("inc-1", evidence_refs=["evt-1", "evt-2"])]

        b1 = preserve_evidence(events, incidents, preserved_at="2026-06-01T10:05:00Z")
        b2 = preserve_evidence(events, incidents, preserved_at="2026-06-01T10:05:00Z")
        b3 = preserve_evidence(events, incidents, preserved_at="2026-06-01T11:00:00Z")

        self.assertEqual(b1.record_count, 3)
        self.assertEqual(b1.event_count, 2)
        self.assertEqual(b1.incident_count, 1)
        self.assertFalse(b1.truncated)
        self.assertEqual(b1.evidence_sha256, b2.evidence_sha256)
        self.assertEqual(b1.bundle_sha256, b2.bundle_sha256)
        # Same content preserved at a different timestamp keeps identical evidence_sha256
        # while producing a distinct custody bundle_sha256.
        self.assertEqual(b1.evidence_sha256, b3.evidence_sha256)
        self.assertNotEqual(b1.bundle_sha256, b3.bundle_sha256)
        self.assertTrue(b1.verify_integrity())
        self.assertTrue(verify_evidence_bundle(b1))

    def test_deep_sanitization_and_redaction_of_secrets_and_pii(self) -> None:
        raw_password = "SuperSecretPassword!99"
        raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        raw_api_key = "sk_live_9876543210abcdef1234"
        raw_cookie_val = "sess_ultra_secret_cookie_999"
        raw_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END PRIVATE KEY-----"
        raw_ipv4 = "203.0.113.42"
        raw_ipv6 = "2001:db8::42"
        raw_email = "victim@example.com"

        event = _make_event(
            "evt-secret-1",
            source_key="src_pseudo_123",
            account_key="acct_pseudo_456",
            session_key="sess_pseudo_789",
            route=f"/login?token=inline_tok_777&email={raw_email}",
            features={
                "password": raw_password,
                "safe_count": 4,
                "note": f"Caller from {raw_ipv4} and {raw_ipv6} with {raw_api_key}",
            },
            metadata={
                "Authorization": f"Bearer {raw_jwt}",
                "cookie": f"PHPSESSID={raw_cookie_val}",
                "nested": {
                    "api_key": raw_api_key,
                    "private_key": raw_pem,
                    "secret": "top-secret-value",
                    "free_text": (
                        f"Header Cookie: a=1; sid={raw_cookie_val}\n"
                        f"Contact {raw_email} from {raw_ipv4} "
                        f"with password={raw_password} and \x1b[31mANSI\x1b[0m"
                    ),
                },
            },
            extra={"password": raw_password, "cookie": raw_cookie_val},
        )
        incident = _make_incident(
            "inc-secret-1",
            evidence_refs=["evt-secret-1"],
            timeline=[
                {
                    "occurred_at": "2026-06-01T10:01:00Z",
                    "type": "incident.triggered",
                    "summary": f"Failure for {raw_email} from {raw_ipv4} using Bearer {raw_jwt}",
                    "event_ref": "evt-secret-1",
                }
            ],
            metadata={"token": raw_jwt, "client_ip": raw_ipv4},
        )

        bundle = preserve_evidence([event], [incident], preserved_at="2026-06-01T10:05:00Z")
        self.assertGreater(bundle.redactions_applied, 0)

        serialized = json.dumps(bundle.to_dict(), sort_keys=True)
        for leaked in (
            raw_password,
            raw_jwt,
            raw_api_key,
            raw_cookie_val,
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj",
            raw_ipv4,
            raw_ipv6,
            raw_email,
            "inline_tok_777",
            "top-secret-value",
            "\x1b[31m",
        ):
            self.assertNotIn(leaked, serialized, f"Sensitive value leaked into bundle: {leaked!r}")

        # Pseudonymous Klyvex keys and semver/timestamps must remain intact.
        preserved_ev = bundle.events[0]
        self.assertEqual(preserved_ev["schema_version"], "0.1.0")
        self.assertEqual(preserved_ev["occurred_at"], "2026-06-01T10:00:00Z")
        self.assertEqual(preserved_ev["source_key"], "src_pseudo_123")
        self.assertEqual(preserved_ev["account_key"], "acct_pseudo_456")
        self.assertEqual(preserved_ev["session_key"], "sess_pseudo_789")
        self.assertEqual(preserved_ev["features"]["password"], "[REDACTED]")
        self.assertEqual(preserved_ev["features"]["safe_count"], 4)
        self.assertNotIn("password", preserved_ev)
        self.assertNotIn("cookie", preserved_ev)

    def test_tamper_detection_catches_in_place_mutation(self) -> None:
        bundle = preserve_evidence(
            [_make_event("evt-1")],
            [_make_incident("inc-1", evidence_refs=["evt-1"])],
            preserved_at="2026-06-01T10:05:00Z",
        )
        self.assertTrue(verify_evidence_bundle(bundle))

        # Mutate preserved event in place to simulate post-preservation tampering.
        bundle.events[0]["route"] = "/tampered"
        self.assertFalse(verify_evidence_bundle(bundle))
        self.assertFalse(bundle.verify_integrity())

        with self.assertRaises(ValueError):
            build_case_report(bundle)

        att = AuthorizationAttestation(
            environment_id="local-dev",
            owner="sec-team",
            scope_allowlist=("127.0.0.1",),
            expires_at="2027-01-01T00:00:00Z",
            explicit_consent=True,
        )
        with self.assertRaises(ValueError):
            build_authorized_replay_plan(
                bundle,
                attestation=att,
                target_base_url="http://127.0.0.1:8080",
                now="2026-06-01T10:10:00Z",
            )

    def test_hard_record_caps_and_lazy_bounded_truncation(self) -> None:
        consumed = 0

        def _event_generator():
            nonlocal consumed
            for i in range(50):
                consumed += 1
                yield _make_event(f"evt-{i:03d}")

        bundle = preserve_evidence(
            _event_generator(),
            max_events=5,
            preserved_at="2026-06-01T10:05:00Z",
        )
        self.assertEqual(bundle.event_count, 5)
        self.assertTrue(bundle.truncated)
        self.assertTrue(bundle.truncated_events)
        self.assertFalse(bundle.truncated_incidents)
        # Stopped reading immediately upon seeing the 6th item (truncation boundary).
        self.assertEqual(consumed, 6)

        with self.assertRaises(ValueError):
            preserve_evidence([], max_events=MAX_EVENTS + 1)
        with self.assertRaises(ValueError):
            preserve_evidence([], max_incidents=MAX_INCIDENTS + 1)
        with self.assertRaises(ValueError):
            preserve_evidence([], max_events=0)
        with self.assertRaises(ValueError):
            preserve_evidence([], max_events=True)  # type: ignore[arg-type]

    def test_fail_closed_on_malformed_inputs(self) -> None:
        with self.assertRaises(ValueError):
            preserve_evidence("not-a-list")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            preserve_evidence([{"event_id": "missing-required"}])
        with self.assertRaises(ValueError):
            preserve_evidence([_make_event("e1", event_type="unknown.type")])
        with self.assertRaises(ValueError):
            preserve_evidence([_make_event("e1", occurred_at="2026-06-01 10:00:00")])
        with self.assertRaises(ValueError):
            preserve_evidence([_make_event("e1", status_class="9xx")])
        with self.assertRaises(ValueError):
            preserve_evidence([_make_event("e1", outcome="bogus")])
        with self.assertRaises(ValueError):
            preserve_evidence([_make_event("e1", features={"bad": float("nan")})])
        with self.assertRaises(ValueError):
            preserve_evidence([], [{"incident_id": "missing-fields"}])
        with self.assertRaises(ValueError):
            preserve_evidence([], [_make_incident("i1", score=-5.0)])


class TestTimelineReconstruction(unittest.TestCase):
    def test_chronological_ordering_all_phases_and_deltas(self) -> None:
        # Deliberately pass events out of chronological order and with mixed timezone offsets.
        events = [
            _make_event(
                "evt-5",
                event_type="admin.auth_failure",
                occurred_at="2026-06-01T12:01:00+02:00",  # 10:01:00Z
                route="/admin/login",
            ),
            _make_event(
                "evt-1",
                event_type="request.malformed",
                occurred_at="2026-06-01T10:00:00Z",
                route="/api/v1/search",
                method="GET",
            ),
            _make_event(
                "evt-3",
                event_type="authorization.denied",
                occurred_at="2026-06-01T10:00:30Z",
                route="/api/v1/billing",
                outcome="denied",
            ),
            _make_event(
                "evt-2",
                event_type="auth.login_failure",
                occurred_at="2026-06-01T10:00:10Z",
                route="/login",
            ),
            _make_event(
                "evt-4",
                event_type="session.invalidated",
                occurred_at="2026-06-01T10:00:45Z",
                session_key="sess_1",
                outcome="success",
            ),
        ]
        incident = _make_incident(
            "inc-tl-1",
            evidence_refs=["evt-2", "evt-5"],
            timeline=[
                {
                    "occurred_at": "2026-06-01T10:01:00Z",
                    "type": "incident.triggered",
                    "summary": "Admin authentication failure burst detected",
                    "event_ref": "evt-5",
                }
            ],
        )

        bundle = preserve_evidence(events, [incident], preserved_at="2026-06-01T10:05:00Z")
        timeline = reconstruct_timeline(bundle)

        self.assertEqual(len(timeline), 6)
        self.assertEqual(
            [t.phase for t in timeline],
            [
                "reconnaissance_or_malformed",
                "authentication_pressure",
                "authorization_probing",
                "session_anomaly",
                "administrative_targeting",
                "incident_recorded",
            ],
        )
        self.assertEqual(
            [t.event_ref for t in timeline],
            ["evt-1", "evt-2", "evt-3", "evt-4", "evt-5", "evt-5"],
        )
        self.assertEqual(
            [t.elapsed_seconds for t in timeline],
            [0.0, 10.0, 30.0, 45.0, 60.0, 60.0],
        )
        self.assertEqual(
            [t.delta_from_previous_seconds for t in timeline],
            [0.0, 10.0, 20.0, 15.0, 15.0, 0.0],
        )
        self.assertEqual(timeline[-1].incident_ref, "inc-tl-1")

    def test_incident_with_empty_timeline_gets_created_entry(self) -> None:
        inc = _make_incident("inc-empty-tl", evidence_refs=[], timeline=[])
        bundle = preserve_evidence([], [inc], preserved_at="2026-06-01T10:05:00Z")
        timeline = reconstruct_timeline(bundle)
        self.assertEqual(len(timeline), 1)
        self.assertEqual(timeline[0].phase, "incident_recorded")
        self.assertEqual(timeline[0].incident_ref, "inc-empty-tl")


class TestActivityClustering(unittest.TestCase):
    def test_multi_key_chaining_time_window_and_route_boundaries(self) -> None:
        events = [
            # Chain 1: e1 -> e2 via account_key, e2 -> e3 via session_key (within 300s).
            _make_event(
                "e1",
                occurred_at="2026-06-01T10:00:00Z",
                source_key="src_1",
                account_key="acct_1",
                session_key=None,
                route="/login",
            ),
            _make_event(
                "e2",
                event_type="auth.login_success",
                occurred_at="2026-06-01T10:01:00Z",
                source_key="src_2",
                account_key="acct_1",
                session_key="sess_1",
                route="/login",
                status_class="2xx",
                outcome="success",
            ),
            _make_event(
                "e3",
                event_type="authorization.denied",
                occurred_at="2026-06-01T10:02:00Z",
                source_key=None,
                account_key=None,
                session_key="sess_1",
                route="/admin/users",
                outcome="denied",
            ),
            # Separate cluster: same source_key as e1 but outside 300s window (10:15:00Z).
            _make_event(
                "e4",
                occurred_at="2026-06-01T10:15:00Z",
                source_key="src_1",
                account_key="acct_9",
                route="/login",
            ),
            # Separate cluster: different source_key & account_key on same /login route at 10:00:15Z
            # MUST NOT falsely merge with Chain 1 via route!
            _make_event(
                "e5",
                occurred_at="2026-06-01T10:00:15Z",
                source_key="src_unrelated",
                account_key="acct_unrelated",
                route="/login",
            ),
            # Route-only cluster: two keyless events sharing /api/probe within window.
            _make_event(
                "e6",
                event_type="request.malformed",
                occurred_at="2026-06-01T10:00:05Z",
                source_key=None,
                account_key=None,
                session_key=None,
                route="/api/probe",
            ),
            _make_event(
                "e7",
                event_type="request.malformed",
                occurred_at="2026-06-01T10:00:20Z",
                source_key=None,
                account_key=None,
                session_key=None,
                route="/api/probe",
            ),
        ]
        inc = _make_incident("inc-chain", evidence_refs=["e1", "e3"])
        bundle = preserve_evidence(events, [inc], preserved_at="2026-06-01T10:20:00Z")
        clusters = group_related_activity(bundle, window_seconds=300)

        self.assertEqual(len(clusters), 4)
        by_events = {c.event_ids: c for c in clusters}
        self.assertIn(("e1", "e2", "e3"), by_events)
        self.assertIn(("e4",), by_events)
        self.assertIn(("e5",), by_events)
        self.assertIn(("e6", "e7"), by_events)

        chained = by_events[("e1", "e2", "e3")]
        self.assertEqual(chained.incident_ids, ("inc-chain",))
        self.assertIn("account_key", chained.linking_dimensions)
        self.assertIn("session_key", chained.linking_dimensions)
        self.assertEqual(chained.grouping_label, "pseudonymous_behavioral_grouping")
        self.assertEqual(chained.attribution_disclaimer, PSEUDONYMOUS_ATTRIBUTION_NOTE)

        route_cluster = by_events[("e6", "e7")]
        self.assertIn("route", route_cluster.linking_dimensions)

    def test_redacted_raw_ip_keys_do_not_falsely_merge_clusters(self) -> None:
        events = [
            _make_event("e1", source_key="203.0.113.10", account_key="acct_a", route="/a"),
            _make_event("e2", source_key="198.51.100.20", account_key="acct_b", route="/b"),
        ]
        bundle = preserve_evidence(events, preserved_at="2026-06-01T10:05:00Z")
        self.assertEqual(bundle.events[0]["source_key"], "[REDACTED_IP]")
        self.assertEqual(bundle.events[1]["source_key"], "[REDACTED_IP]")
        clusters = group_related_activity(bundle)
        self.assertEqual(len(clusters), 2)


class TestBehavioralIndicatorDerivation(unittest.TestCase):
    def test_derives_confirmed_and_heuristic_indicators(self) -> None:
        events = [
            # Credential stuffing / spraying: src_spray hits 3 distinct accounts with failures.
            _make_event("e1", occurred_at="2026-06-01T10:00:00Z", source_key="src_spray", account_key="acct_1", route="/login"),
            _make_event("e2", occurred_at="2026-06-01T10:00:05Z", source_key="src_spray", account_key="acct_2", route="/login"),
            _make_event("e3", occurred_at="2026-06-01T10:00:10Z", source_key="src_spray", account_key="acct_3", route="/login"),
            _make_event("e4", occurred_at="2026-06-01T10:00:15Z", source_key="src_spray", account_key="acct_1", route="/login"),
            _make_event("e5", occurred_at="2026-06-01T10:00:20Z", source_key="src_spray", account_key="acct_2", route="/login"),
            # Distributed targeting: 3 distinct sources fail against acct_vip.
            _make_event("e6", occurred_at="2026-06-01T10:00:25Z", source_key="src_d1", account_key="acct_vip", route="/login"),
            _make_event("e7", occurred_at="2026-06-01T10:00:26Z", source_key="src_d2", account_key="acct_vip", route="/login"),
            _make_event("e8", occurred_at="2026-06-01T10:00:27Z", source_key="src_d3", account_key="acct_vip", route="/login"),
            # Admin targeting.
            _make_event(
                "e9",
                event_type="admin.auth_failure",
                occurred_at="2026-06-01T10:00:30Z",
                source_key="src_admin_probe",
                account_key="acct_admin",
                route="/admin/login",
            ),
            # Session anomaly: login success without rotation for sess_unrotated; rotated OK for sess_ok.
            _make_event(
                "e10",
                event_type="auth.login_success",
                occurred_at="2026-06-01T10:00:35Z",
                source_key="src_ok",
                account_key="acct_ok",
                session_key="sess_unrotated",
                route="/login",
                status_class="2xx",
                outcome="success",
            ),
            _make_event(
                "e11",
                event_type="auth.login_success",
                occurred_at="2026-06-01T10:00:40Z",
                source_key="src_ok",
                account_key="acct_ok",
                session_key="sess_ok",
                route="/login",
                status_class="2xx",
                outcome="success",
            ),
            _make_event(
                "e12",
                event_type="session.rotated",
                occurred_at="2026-06-01T10:00:42Z",
                source_key="src_ok",
                account_key="acct_ok",
                session_key="sess_ok",
                route="/login",
                status_class="2xx",
                outcome="success",
            ),
            # Repeated session invalidation.
            _make_event("e13", event_type="session.invalidated", occurred_at="2026-06-01T10:00:50Z", session_key="sess_churn", outcome="success"),
            _make_event("e14", event_type="session.invalidated", occurred_at="2026-06-01T10:00:55Z", session_key="sess_churn", outcome="success"),
            _make_event("e15", event_type="session.invalidated", occurred_at="2026-06-01T10:00:58Z", session_key="sess_churn", outcome="success"),
        ]
        incidents = [
            _make_incident("inc-1", rule_ids=["KLY-RT-001", "KLY-RT-003"], evidence_refs=["e1", "e9"]),
            _make_incident(
                "inc-2",
                classification="session_anomaly",
                rule_ids=["KLY-RT-005"],
                evidence_refs=["e10", "e13"],
            ),
        ]

        bundle = preserve_evidence(events, incidents, preserved_at="2026-06-01T10:05:00Z")
        indicators = derive_indicators(bundle)
        by_type: dict[str, list[bts.BehavioralIndicator]] = {}
        for ind in indicators:
            by_type.setdefault(ind.indicator_type, []).append(ind)

        self.assertIn("targeted_route", by_type)
        self.assertIn("http_method", by_type)
        self.assertIn("status_class", by_type)
        self.assertIn("repeated_failure_rate", by_type)
        self.assertIn("distinct_accounts_per_source", by_type)
        self.assertIn("distinct_sources_per_account", by_type)
        self.assertIn("admin_endpoint_targeting", by_type)
        self.assertIn("session_anomaly_pattern", by_type)
        self.assertIn("active_rule_id", by_type)

        # Credential stuffing indicator for src_spray.
        spray = [i for i in by_type["distinct_accounts_per_source"] if "src_spray" in i.value]
        self.assertEqual(len(spray), 1)
        self.assertEqual(spray[0].confidence, "likely")
        self.assertTrue(spray[0].details["is_heuristic"])
        self.assertEqual(spray[0].details["distinct_account_count"], 3)

        # Distributed targeting for acct_vip.
        dist = [i for i in by_type["distinct_sources_per_account"] if "acct_vip" in i.value]
        self.assertEqual(len(dist), 1)
        self.assertEqual(dist[0].confidence, "likely")
        self.assertEqual(dist[0].details["distinct_source_count"], 3)

        # Session rotation check flags sess_unrotated but NOT sess_ok.
        sess_vals = {i.value for i in by_type["session_anomaly_pattern"]}
        self.assertIn("missing_session_rotation:sess_unrotated", sess_vals)
        self.assertNotIn("missing_session_rotation:sess_ok", sess_vals)
        self.assertIn("repeated_session_invalidation:sess_churn", sess_vals)
        self.assertIn("incident_session_anomaly", sess_vals)

        # Active rules are confirmed telemetry.
        rule_vals = {i.value: i for i in by_type["active_rule_id"]}
        self.assertEqual(set(rule_vals.keys()), {"KLY-RT-001", "KLY-RT-003", "KLY-RT-005"})
        for r_ind in rule_vals.values():
            self.assertEqual(r_ind.confidence, "confirmed")
            self.assertFalse(r_ind.details["is_heuristic"])


class TestSanitizedCaseReports(unittest.TestCase):
    def test_json_and_markdown_reports_zero_secret_leakage_and_determinism(self) -> None:
        raw_secret = "UltraSecretValue_424242"
        raw_cookie = "PHPSESSID=leak_me_never_998877"
        raw_email = "admin@company.example"
        raw_ip = "198.51.100.77"

        events = [
            _make_event(
                "evt-1",
                occurred_at="2026-06-01T10:00:00Z",
                route=f"/admin/login|pipe?password={raw_secret}",
                event_type="admin.auth_failure",
                metadata={
                    "cookie": raw_cookie,
                    "note": f"Attempt from {raw_ip} targeting {raw_email}",
                },
            ),
            _make_event(
                "evt-2",
                occurred_at="2026-06-01T10:00:05Z",
                route="/admin/login",
                event_type="admin.auth_failure",
            ),
            _make_event(
                "evt-3",
                occurred_at="2026-06-01T10:00:10Z",
                route="/admin/login",
                event_type="admin.auth_failure",
            ),
        ]
        incident = _make_incident(
            "inc-admin-1",
            title=f"Admin burst for {raw_email}",
            classification="admin_authentication_abuse",
            score=60.0,
            band="critical",
            rule_ids=["KLY-RT-003"],
            evidence_refs=["evt-1", "evt-2", "evt-3"],
        )

        bundle = preserve_evidence(events, [incident], preserved_at="2026-06-01T10:05:00Z")
        report1 = build_case_report(bundle)
        report2 = build_case_report(bundle)

        self.assertTrue(report1.verify_integrity())
        self.assertTrue(verify_case_report(report1))
        self.assertEqual(report1.case_id, report2.case_id)
        self.assertEqual(report1.report_sha256, report2.report_sha256)
        self.assertEqual(report1.disclaimer, PASSIVE_DISCLAIMER)

        json_out = export_case_report_json(report1)
        md_out = render_case_report_markdown(report1)
        self.assertEqual(json_out, export_case_report_json(report2))
        self.assertEqual(md_out, render_case_report_markdown(report2))

        parsed = json.loads(json_out)
        self.assertEqual(parsed["disclaimer"], PASSIVE_DISCLAIMER)
        self.assertEqual(parsed["evidence_sha256"], bundle.evidence_sha256)
        self.assertEqual(parsed["executive_summary"]["highest_risk_band"], "critical")
        self.assertGreaterEqual(len(parsed["recommendations"]), 1)

        # Markdown contains key sections and escaped pipe character.
        self.assertIn(PASSIVE_DISCLAIMER, md_out)
        self.assertIn("## Integrity & Chain of Custody", md_out)
        self.assertIn("## Reconstructed Timeline", md_out)
        self.assertIn("## Derived Behavioral Indicators", md_out)
        self.assertIn("## Defensive Hardening Recommendations", md_out)
        self.assertIn("\\|pipe", md_out)

        for secret in (raw_secret, "leak_me_never_998877", raw_email, raw_ip):
            self.assertNotIn(secret, json_out)
            self.assertNotIn(secret, md_out)

    def test_empty_bundle_report(self) -> None:
        bundle = preserve_evidence([], [], preserved_at="2026-06-01T10:00:00Z")
        report = build_case_report(bundle)
        self.assertTrue(report.verify_integrity())
        self.assertEqual(report.executive_summary["event_count"], 0)
        self.assertEqual(len(report.clusters), 0)
        self.assertEqual(len(report.timeline), 0)
        self.assertEqual(len(report.recommendations), 1)
        self.assertIn(PASSIVE_DISCLAIMER, render_case_report_markdown(report))


class TestAuthorizedReplayEnforcement(unittest.TestCase):
    def setUp(self) -> None:
        self.now = "2026-06-01T12:00:00Z"
        self.future = "2026-06-02T12:00:00Z"
        self.past = "2026-06-01T11:59:59Z"
        self.bundle = preserve_evidence(
            [
                _make_event(
                    "evt-r1",
                    occurred_at="2026-06-01T10:00:00Z",
                    source_key="prod_src_xyz",
                    account_key="prod_acct_xyz",
                    session_key="prod_sess_xyz",
                    route="/login?token=should_not_appear",
                    method="POST",
                ),
                _make_event(
                    "evt-r2",
                    event_type="authorization.denied",
                    occurred_at="2026-06-01T10:00:12Z",
                    source_key="prod_src_xyz",
                    account_key="prod_acct_xyz",
                    route="/api/v1/admin",
                    method="GET",
                    outcome="denied",
                ),
            ],
            preserved_at="2026-06-01T10:05:00Z",
        )

    def test_valid_local_and_staging_targets_produce_offline_dry_run_plan(self) -> None:
        valid_cases = [
            (("127.0.0.1",), "http://127.0.0.1:8080"),
            (("localhost",), "http://localhost:3000/staging"),
            (("http://127.0.0.1:8080",), "http://127.0.0.1:8080/"),
            (("::1",), "http://[::1]:8080"),
            (("staging.internal",), "https://staging.internal"),
            (("10.10.0.5",), "http://10.10.0.5:8000"),
            (("192.168.1.50",), "http://192.168.1.50:9000"),
            (("app.local",), "https://app.local:8443"),
        ]
        for allowlist, target in valid_cases:
            with self.subTest(allowlist=allowlist, target=target):
                att = AuthorizationAttestation(
                    environment_id="staging-env-1",
                    owner="platform-security",
                    scope_allowlist=allowlist,
                    expires_at=self.future,
                    explicit_consent=True,
                )
                plan = build_authorized_replay_plan(
                    self.bundle,
                    attestation=att,
                    target_base_url=target,
                    now=self.now,
                )
                self.assertEqual(plan.mode, "offline_dry_run")
                self.assertFalse(plan.network_execution_enabled)
                self.assertEqual(plan.step_count, 2)
                self.assertEqual(plan.steps[0].offset_seconds, 0.0)
                self.assertEqual(plan.steps[1].offset_seconds, 12.0)
                # Query string stripped and production keys remapped to synthetic aliases.
                self.assertEqual(plan.steps[0].route, "/login")
                self.assertEqual(plan.steps[0].synthetic_source_key, "replay_src_001")
                self.assertEqual(plan.steps[0].synthetic_account_key, "replay_acct_001")
                self.assertEqual(plan.steps[0].synthetic_session_key, "replay_sess_001")
                serialized = json.dumps(plan.to_dict(), sort_keys=True)
                self.assertNotIn("prod_src_xyz", serialized)
                self.assertNotIn("prod_acct_xyz", serialized)
                self.assertNotIn("should_not_appear", serialized)

    def test_rejects_missing_attestation_and_missing_consent(self) -> None:
        with self.assertRaises(PermissionError):
            build_authorized_replay_plan(
                self.bundle,
                attestation=None,
                target_base_url="http://127.0.0.1:8080",
                now=self.now,
            )

        for bad_consent in (False, 1, "yes", None):
            with self.subTest(bad_consent=bad_consent):
                att = AuthorizationAttestation(
                    environment_id="local-dev",
                    owner="sec-team",
                    scope_allowlist=("127.0.0.1",),
                    expires_at=self.future,
                    explicit_consent=bad_consent,  # type: ignore[arg-type]
                )
                with self.assertRaises(PermissionError):
                    build_authorized_replay_plan(
                        self.bundle,
                        attestation=att,
                        target_base_url="http://127.0.0.1:8080",
                        now=self.now,
                    )

    def test_rejects_expired_attestation(self) -> None:
        for exp in (self.past, self.now):
            att = AuthorizationAttestation(
                environment_id="local-dev",
                owner="sec-team",
                scope_allowlist=("127.0.0.1",),
                expires_at=exp,
                explicit_consent=True,
            )
            with self.assertRaises(PermissionError):
                build_authorized_replay_plan(
                    self.bundle,
                    attestation=att,
                    target_base_url="http://127.0.0.1:8080",
                    now=self.now,
                )

    def test_rejects_wildcards_in_allowlist_and_target(self) -> None:
        for wildcard_entry in ("*", "*.localhost", "127.0.0.*", "http://localhost:*", "staging?.local"):
            with self.subTest(wildcard_entry=wildcard_entry):
                att = AuthorizationAttestation(
                    environment_id="local-dev",
                    owner="sec-team",
                    scope_allowlist=(wildcard_entry,),
                    expires_at=self.future,
                    explicit_consent=True,
                )
                with self.assertRaises(ValueError):
                    build_authorized_replay_plan(
                        self.bundle,
                        attestation=att,
                        target_base_url="http://localhost:8080",
                        now=self.now,
                    )

    def test_rejects_external_public_and_metadata_hosts(self) -> None:
        forbidden_hosts = [
            ("example.com", "https://example.com"),
            ("attacker.org", "https://attacker.org"),
            ("localhost.evil.com", "https://localhost.evil.com"),
            ("8.8.8.8", "http://8.8.8.8"),
            ("203.0.113.10", "http://203.0.113.10:8080"),
            ("2001:4860:4860::8888", "http://[2001:4860:4860::8888]"),
            ("169.254.169.254", "http://169.254.169.254"),
            ("0.0.0.0", "http://0.0.0.0:8080"),
            ("fe80::1", "http://[fe80::1]:8080"),
        ]
        for host_entry, target_url in forbidden_hosts:
            with self.subTest(host_entry=host_entry):
                att = AuthorizationAttestation(
                    environment_id="bad-env",
                    owner="sec-team",
                    scope_allowlist=(host_entry,),
                    expires_at=self.future,
                    explicit_consent=True,
                )
                with self.assertRaises(PermissionError):
                    build_authorized_replay_plan(
                        self.bundle,
                        attestation=att,
                        target_base_url=target_url,
                        now=self.now,
                    )

    def test_rejects_non_allowlisted_host_port_or_scheme(self) -> None:
        att_host = AuthorizationAttestation(
            environment_id="local-dev",
            owner="sec-team",
            scope_allowlist=("127.0.0.1",),
            expires_at=self.future,
            explicit_consent=True,
        )
        with self.assertRaises(PermissionError):
            build_authorized_replay_plan(
                self.bundle,
                attestation=att_host,
                target_base_url="http://localhost:8080",
                now=self.now,
            )

        att_origin = AuthorizationAttestation(
            environment_id="local-dev",
            owner="sec-team",
            scope_allowlist=("http://127.0.0.1:8080",),
            expires_at=self.future,
            explicit_consent=True,
        )
        # Wrong port rejected.
        with self.assertRaises(PermissionError):
            build_authorized_replay_plan(
                self.bundle,
                attestation=att_origin,
                target_base_url="http://127.0.0.1:9090",
                now=self.now,
            )
        # Wrong scheme rejected.
        with self.assertRaises(PermissionError):
            build_authorized_replay_plan(
                self.bundle,
                attestation=att_origin,
                target_base_url="https://127.0.0.1:8080",
                now=self.now,
            )

    def test_rejects_malformed_urls_and_attestation_fields(self) -> None:
        att = AuthorizationAttestation(
            environment_id="local-dev",
            owner="sec-team",
            scope_allowlist=("localhost",),
            expires_at=self.future,
            explicit_consent=True,
        )
        for bad_url in (
            "http://user:pass@localhost:8080",
            "http://localhost:8080?x=1",
            "http://localhost:8080#frag",
            "http://localhost:8080/../etc/passwd",
            "http://localhost:8080/%2e%2e/secret",
            "file://localhost/etc/passwd",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    build_authorized_replay_plan(
                        self.bundle,
                        attestation=att,
                        target_base_url=bad_url,
                        now=self.now,
                    )

        with self.assertRaises(ValueError):
            AuthorizationAttestation(
                environment_id="local-dev",
                owner="sec-team",
                scope_allowlist="localhost",  # type: ignore[arg-type]
                expires_at=self.future,
                explicit_consent=True,
            )


if __name__ == "__main__":
    unittest.main()
