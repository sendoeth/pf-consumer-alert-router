#!/usr/bin/env python3
"""Comprehensive test suite for pf-consumer-alert-router.

Tests route_alerts.py (15 classes, 13 evaluators) and verify_alerts.py
(18 verification categories, 717+ checks) with 130+ test methods across
15 test classes.

Usage:
    python3 -m pytest tests/test_alerts.py -v
    python3 -m unittest tests.test_alerts -v
"""

import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

import route_alerts
from route_alerts import (
    _alert_id,
    _now_iso,
    _report_id,
    _safe_get,
    _sha256,
    AcceptanceEvaluator,
    AdoptionEvaluator,
    AlertHistoryBuilder,
    ALL_EVALUATORS,
    BacktestEvaluator,
    CalibrationEvaluator,
    DiscoveryEvaluator,
    DriftEvaluator,
    EscalationEngine,
    ForensicsEvaluator,
    HashChainBuilder,
    HealthEvaluator,
    LimitationGenerator,
    MonitoringEvaluator,
    ReportBuilder,
    ResolutionTracker,
    RoutingMetadataBuilder,
    RoutingSummaryBuilder,
    SeverityRanker,
    SimulatorEvaluator,
    SuppressionEngine,
    SynthesizerEvaluator,
    TopThreeBuilder,
    TrustEvaluator,
    TunerEvaluator,
)

from verify_alerts import AlertVerifier, score_to_grade

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
FIXTURES_DIR = os.path.join(PROJECT_ROOT, "consumer_artifacts")
PIPELINE_REPORT_PATH = os.path.join(FIXTURES_DIR, "pipeline_report.json")
MONITORING_LOG_PATH = os.path.join(FIXTURES_DIR, "monitoring_log.json")
EXAMPLE_REPORT_PATH = os.path.join(PROJECT_ROOT, "examples", "alert_report.json")


def _load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _load_pipeline_report():
    return _load_json(PIPELINE_REPORT_PATH)


def _load_monitoring_log():
    return _load_json(MONITORING_LOG_PATH)


def _empty_monitoring():
    return {"entries": [], "summary": {"current_status": "UNKNOWN"}}


def _make_stage(stage_id, score=1.0, status="PASSED", verdict="", detail="",
                grade="A"):
    return {
        "stage_id": stage_id,
        "stage_name": stage_id,
        "status": status,
        "verdict": verdict,
        "grade": grade,
        "score": score,
        "detail": detail,
    }


def _build_report_from_fixtures():
    """Build a report using real fixtures for integration tests."""
    pipeline = _load_pipeline_report()
    monitoring = _load_monitoring_log()
    builder = ReportBuilder(pipeline, monitoring)
    return builder.build()


# =========================================================================
# 1. TestHelpers
# =========================================================================
class TestHelpers(unittest.TestCase):
    """Test helper functions: _sha256, _alert_id, _report_id, _safe_get, _now_iso."""

    def test_sha256_deterministic(self):
        result = _sha256("hello")
        expected = hashlib.sha256(b"hello").hexdigest()
        self.assertEqual(result, expected)

    def test_sha256_empty_string(self):
        result = _sha256("")
        expected = hashlib.sha256(b"").hexdigest()
        self.assertEqual(result, expected)

    def test_alert_id_format(self):
        aid = _alert_id("S00-DISCOVERY", "test trigger")
        self.assertRegex(aid, r"^ALT-[0-9a-f]{8}$")

    def test_alert_id_deterministic(self):
        a1 = _alert_id("S00-DISCOVERY", "trigger_a")
        a2 = _alert_id("S00-DISCOVERY", "trigger_a")
        self.assertEqual(a1, a2)

    def test_report_id_format(self):
        content_hash = "abcdef1234567890" * 4
        rid = _report_id(content_hash)
        self.assertRegex(rid, r"^CAR-[A-F0-9]{12}$")

    def test_report_id_uses_first_12_chars(self):
        content_hash = "abcdef1234567890" * 4
        rid = _report_id(content_hash)
        self.assertEqual(rid, "CAR-ABCDEF123456")

    def test_safe_get_nested(self):
        d = {"a": {"b": {"c": 42}}}
        self.assertEqual(_safe_get(d, "a", "b", "c"), 42)

    def test_safe_get_missing_key(self):
        d = {"a": {"b": 1}}
        self.assertIsNone(_safe_get(d, "a", "x"))

    def test_safe_get_with_default(self):
        d = {"a": 1}
        self.assertEqual(_safe_get(d, "b", default="fallback"), "fallback")

    def test_safe_get_non_dict(self):
        self.assertIsNone(_safe_get("not a dict", "key"))

    def test_now_iso_format(self):
        result = _now_iso()
        self.assertRegex(result, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_now_iso_parseable(self):
        result = _now_iso()
        dt = datetime.fromisoformat(result.replace("Z", "+00:00"))
        self.assertIsNotNone(dt)


# =========================================================================
# 2. TestStageEvaluators
# =========================================================================
class TestStageEvaluators(unittest.TestCase):
    """Test each of the 13 stage evaluators with passing and failing inputs."""

    def setUp(self):
        self.empty_mon = _empty_monitoring()

    # -- S00-DISCOVERY --
    def test_discovery_no_alert_high_score(self):
        stage = _make_stage("S00-DISCOVERY", score=0.90)
        ev = DiscoveryEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_discovery_critical_low_score(self):
        stage = _make_stage("S00-DISCOVERY", score=0.20)
        ev = DiscoveryEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertEqual(alert["stage_id"], "S00-DISCOVERY")

    def test_discovery_low_alert(self):
        stage = _make_stage("S00-DISCOVERY", score=0.80)
        ev = DiscoveryEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "LOW")

    def test_discovery_medium_alert(self):
        stage = _make_stage("S00-DISCOVERY", score=0.60)
        ev = DiscoveryEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "MEDIUM")

    # -- S01-HEALTH --
    def test_health_no_alert_high_score(self):
        stage = _make_stage("S01-HEALTH", score=0.90)
        ev = HealthEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_health_critical_failed_status(self):
        stage = _make_stage("S01-HEALTH", score=0.50, status="FAILED")
        ev = HealthEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    def test_health_low_trending_down(self):
        """Health score OK but monitoring shows downward trend."""
        stage = _make_stage("S01-HEALTH", score=0.80)
        mon = {
            "entries": [{
                "tool_verdicts": {"health": {"score": 0.80}},
                "deltas": {"health_score_delta": -0.05},
            }],
        }
        ev = HealthEvaluator()
        alert = ev.evaluate(stage, mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "LOW")

    # -- S02-TRUST --
    def test_trust_no_alert_high_score(self):
        stage = _make_stage("S02-TRUST", score=0.90)
        ev = TrustEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_trust_high_alert(self):
        stage = _make_stage("S02-TRUST", score=0.45)
        ev = TrustEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "HIGH")

    # -- S03-ACCEPTANCE --
    def test_acceptance_no_alert(self):
        stage = _make_stage("S03-ACCEPTANCE", score=0.90, detail="7/7 checks passed")
        ev = AcceptanceEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_acceptance_critical_failed(self):
        stage = _make_stage("S03-ACCEPTANCE", score=0.20, status="FAILED",
                            detail="1/7 checks passed")
        ev = AcceptanceEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    def test_acceptance_low_checks_failed(self):
        stage = _make_stage("S03-ACCEPTANCE", score=0.85,
                            detail="5/7 checks passed")
        ev = AcceptanceEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "LOW")

    # -- S04-BACKTEST --
    def test_backtest_no_alert(self):
        stage = _make_stage("S04-BACKTEST", score=0.65)
        ev = BacktestEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_backtest_high_alert(self):
        stage = _make_stage("S04-BACKTEST", score=0.45)
        ev = BacktestEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "HIGH")

    # -- S05-TUNER --
    def test_tuner_no_alert(self):
        stage = _make_stage("S05-TUNER", score=0.90,
                            detail="Actions: {'BTC': 'KEEP', 'ETH': 'KEEP'}")
        ev = TunerEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_tuner_medium_invert(self):
        stage = _make_stage("S05-TUNER", score=0.90,
                            detail="Actions: {'BTC': 'KEEP', 'SOL': 'INVERT'}")
        ev = TunerEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "MEDIUM")

    # -- S06-CALIBRATION --
    def test_calibration_no_alert(self):
        stage = _make_stage("S06-CALIBRATION", score=0.99,
                            verdict="UNDIFFERENTIATED, ECE 0.008")
        ev = CalibrationEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_calibration_critical_high_ece(self):
        stage = _make_stage("S06-CALIBRATION", score=0.50,
                            detail="ECE 0.25 very high")
        ev = CalibrationEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    # -- S07-DRIFT --
    def test_drift_no_alert(self):
        stage = _make_stage("S07-DRIFT", score=0.90, verdict="Severity LOW")
        ev = DriftEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_drift_critical_cusum_alarm(self):
        stage = _make_stage("S07-DRIFT", score=0.50, verdict="HIGH drift detected")
        mon = {"entries": [{"cusum": {"alarm": True}, "deltas": {}}]}
        ev = DriftEvaluator()
        alert = ev.evaluate(stage, mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    # -- S08-FORENSICS --
    def test_forensics_no_alert(self):
        stage = _make_stage("S08-FORENSICS", score=0.90,
                            verdict="10 signals traced, 2 fate changes (20%)")
        ev = ForensicsEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_forensics_critical_high_fate_change(self):
        stage = _make_stage("S08-FORENSICS", score=0.80,
                            verdict="100 signals traced, 55 fate changes 55%",
                            detail="Forensics: 100 signals traced, 55 fate changes (55% rate)")
        ev = ForensicsEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    # -- S09-ADOPTION_LADDER --
    def test_adoption_no_alert(self):
        stage = _make_stage("S09-ADOPTION_LADDER", score=1.0,
                            verdict="Grade A, 100% complete")
        ev = AdoptionEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_adoption_critical_low_completion(self):
        stage = _make_stage("S09-ADOPTION_LADDER", score=0.20,
                            detail="20% complete")
        ev = AdoptionEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    # -- S10-SIMULATOR --
    def test_simulator_no_alert(self):
        stage = _make_stage("S10-SIMULATOR", score=0.75)
        ev = SimulatorEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_simulator_critical_low_accuracy(self):
        stage = _make_stage("S10-SIMULATOR", score=0.35)
        ev = SimulatorEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    # -- S11-SYNTHESIZER --
    def test_synthesizer_no_alert(self):
        stage = _make_stage("S11-SYNTHESIZER", score=0.92,
                            detail="integration mode FULL. Consensus 90%")
        ev = SynthesizerEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_synthesizer_critical_abort(self):
        stage = _make_stage("S11-SYNTHESIZER", score=0.30,
                            detail="integration mode ABORT")
        ev = SynthesizerEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    # -- S12-MONITORING --
    def test_monitoring_no_alert(self):
        stage = _make_stage("S12-MONITORING", score=0.80, grade="B")
        ev = MonitoringEvaluator()
        self.assertIsNone(ev.evaluate(stage, self.empty_mon))

    def test_monitoring_critical_cusum(self):
        stage = _make_stage("S12-MONITORING", score=0.50, grade="B")
        mon = {
            "entries": [{
                "cusum": {"alarm": True},
                "ema_forecast": {"trend_direction": "STABLE"},
            }],
        }
        ev = MonitoringEvaluator()
        alert = ev.evaluate(stage, mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    def test_monitoring_high_grade_d(self):
        stage = _make_stage("S12-MONITORING", score=0.40, grade="D")
        ev = MonitoringEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "HIGH")

    # -- Common alert structure --
    def test_alert_has_required_fields(self):
        """Any triggered alert must have all required fields."""
        stage = _make_stage("S00-DISCOVERY", score=0.20)
        ev = DiscoveryEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        required = [
            "alert_id", "stage_id", "stage_name", "severity",
            "trigger_condition", "cited_sources", "current_value",
            "threshold", "remediation", "routing", "suppression_key",
            "first_seen", "last_seen", "occurrence_count", "escalation_eligible",
        ]
        for field in required:
            self.assertIn(field, alert, f"Missing field: {field}")

    def test_alert_remediation_structure(self):
        stage = _make_stage("S02-TRUST", score=0.20)
        ev = TrustEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        rem = alert["remediation"]
        for field in ["action", "command", "rationale", "urgency"]:
            self.assertIn(field, rem)
        self.assertIn(rem["urgency"],
                      {"IMMEDIATE", "NEXT_CYCLE", "SCHEDULED", "INFORMATIONAL"})

    def test_alert_routing_structure(self):
        stage = _make_stage("S04-BACKTEST", score=0.30)
        ev = BacktestEvaluator()
        alert = ev.evaluate(stage, self.empty_mon)
        routing = alert["routing"]
        for field in ["target", "channel", "dedup_window_hours", "auto_resolve"]:
            self.assertIn(field, routing)


# =========================================================================
# 3. TestAlertCollector (via ALL_EVALUATORS)
# =========================================================================
class TestAlertCollector(unittest.TestCase):
    """Test collecting alerts from multiple evaluators."""

    def test_all_evaluators_registered(self):
        self.assertEqual(len(ALL_EVALUATORS), 13)

    def test_evaluator_stage_ids_unique(self):
        ids = [e.stage_id for e in ALL_EVALUATORS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_collect_from_fixtures(self):
        pipeline = _load_pipeline_report()
        monitoring = _load_monitoring_log()
        stages = {s["stage_id"]: s for s in pipeline["stages"]}
        alerts = []
        for ev in ALL_EVALUATORS:
            stage_data = stages.get(ev.stage_id, {})
            alert = ev.evaluate(stage_data, monitoring)
            if alert:
                alerts.append(alert)
        # From the fixture, we expect at least some alerts (trust, backtest, etc.)
        self.assertGreater(len(alerts), 0)

    def test_collect_empty_stages(self):
        """No stages = no alerts."""
        alerts = []
        for ev in ALL_EVALUATORS:
            alert = ev.evaluate({}, _empty_monitoring())
            if alert:
                alerts.append(alert)
        # With defaults (score=1.0), most evaluators return None
        self.assertEqual(len(alerts), 0)

    def test_collect_all_critical(self):
        """All stages at critical thresholds."""
        alerts = []
        for ev in ALL_EVALUATORS:
            stage = _make_stage(ev.stage_id, score=0.10, status="FAILED",
                                grade="F", detail="0/7 checks passed",
                                verdict="0% complete")
            mon = {
                "entries": [{
                    "cusum": {"alarm": True},
                    "ema_forecast": {"trend_direction": "DEGRADING"},
                    "tool_verdicts": {},
                    "deltas": {"health_score_delta": -0.5,
                               "backtest_accuracy_delta": -0.5},
                }],
            }
            alert = ev.evaluate(stage, mon)
            if alert:
                alerts.append(alert)
        self.assertGreater(len(alerts), 0)

    def test_no_duplicate_alert_ids(self):
        """Each evaluator produces unique alert_ids for different triggers."""
        pipeline = _load_pipeline_report()
        monitoring = _load_monitoring_log()
        stages = {s["stage_id"]: s for s in pipeline["stages"]}
        alerts = []
        for ev in ALL_EVALUATORS:
            stage_data = stages.get(ev.stage_id, {})
            alert = ev.evaluate(stage_data, monitoring)
            if alert:
                alerts.append(alert)
        ids = [a["alert_id"] for a in alerts]
        self.assertEqual(len(ids), len(set(ids)))

    def test_severity_ranker_ordering(self):
        a1 = {"severity": "LOW", "current_value": 0.80, "threshold": 0.85}
        a2 = {"severity": "CRITICAL", "current_value": 0.10, "threshold": 0.30}
        a3 = {"severity": "MEDIUM", "current_value": 0.60, "threshold": 0.70}
        ranked = SeverityRanker.rank([a1, a2, a3])
        self.assertEqual(ranked[0]["severity"], "CRITICAL")
        self.assertEqual(ranked[1]["severity"], "MEDIUM")
        self.assertEqual(ranked[2]["severity"], "LOW")

    def test_severity_ranker_empty(self):
        self.assertEqual(SeverityRanker.rank([]), [])


# =========================================================================
# 4. TestSuppressionEngine
# =========================================================================
class TestSuppressionEngine(unittest.TestCase):
    """Test cooldown-based dedup via SuppressionEngine."""

    def _make_alert(self, stage_id="S00-DISCOVERY", severity="HIGH"):
        now = _now_iso()
        return {
            "alert_id": _alert_id(stage_id, f"{severity} trigger"),
            "stage_id": stage_id,
            "severity": severity,
            "suppression_key": f"{stage_id}:{severity}",
            "first_seen": now,
            "last_seen": now,
            "occurrence_count": 1,
            "routing": RoutingMetadataBuilder.route_for(stage_id, severity),
            "remediation": {"action": "test", "command": "test", "rationale": "test",
                            "urgency": "NEXT_CYCLE"},
            "trigger_condition": "test",
            "cited_sources": [{"artifact": "test", "field_path": "test", "value": 0}],
            "current_value": 0.4,
            "threshold": 0.5,
            "stage_name": "Test",
            "escalation_eligible": True,
        }

    def test_no_previous_all_active(self):
        engine = SuppressionEngine(cooldown_hours=24)
        alerts = [self._make_alert()]
        active, suppressed = engine.apply(alerts, None)
        self.assertEqual(len(active), 1)
        self.assertEqual(len(suppressed), 0)

    def test_suppression_within_cooldown(self):
        engine = SuppressionEngine(cooldown_hours=24)
        alert = self._make_alert()
        prev_report = {"active_alerts": [alert], "suppressed_alerts": []}
        active, suppressed = engine.apply([alert], prev_report)
        self.assertEqual(len(active), 0)
        self.assertEqual(len(suppressed), 1)

    def test_suppression_expired_cooldown(self):
        engine = SuppressionEngine(cooldown_hours=0.0001)  # ~0.36 seconds
        alert = self._make_alert()
        old_time = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        prev_alert = dict(alert)
        prev_alert["last_seen"] = old_time
        prev_report = {"active_alerts": [prev_alert], "suppressed_alerts": []}
        active, suppressed = engine.apply([alert], prev_report)
        self.assertEqual(len(active), 1)
        self.assertEqual(len(suppressed), 0)

    def test_different_keys_not_suppressed(self):
        engine = SuppressionEngine(cooldown_hours=24)
        alert1 = self._make_alert("S00-DISCOVERY", "HIGH")
        alert2 = self._make_alert("S01-HEALTH", "CRITICAL")
        prev_report = {"active_alerts": [alert1], "suppressed_alerts": []}
        active, suppressed = engine.apply([alert2], prev_report)
        self.assertEqual(len(active), 1)
        self.assertEqual(len(suppressed), 0)

    def test_suppressed_record_structure(self):
        engine = SuppressionEngine(cooldown_hours=24)
        alert = self._make_alert()
        prev_report = {"active_alerts": [alert], "suppressed_alerts": []}
        _, suppressed = engine.apply([alert], prev_report)
        self.assertEqual(len(suppressed), 1)
        rec = suppressed[0]
        for field in ["alert_id", "stage_id", "severity", "suppression_key",
                      "reason", "suppressed_at", "cooldown_expires_at",
                      "original_occurrence_count"]:
            self.assertIn(field, rec, f"Missing field: {field}")

    def test_cooldown_expires_after_suppressed(self):
        engine = SuppressionEngine(cooldown_hours=24)
        alert = self._make_alert()
        prev_report = {"active_alerts": [alert], "suppressed_alerts": []}
        _, suppressed = engine.apply([alert], prev_report)
        rec = suppressed[0]
        sa = datetime.fromisoformat(rec["suppressed_at"].replace("Z", "+00:00"))
        exp = datetime.fromisoformat(rec["cooldown_expires_at"].replace("Z", "+00:00"))
        self.assertGreater(exp, sa)

    def test_empty_previous_alerts(self):
        engine = SuppressionEngine(cooldown_hours=24)
        alert = self._make_alert()
        prev_report = {"active_alerts": [], "suppressed_alerts": []}
        active, suppressed = engine.apply([alert], prev_report)
        self.assertEqual(len(active), 1)
        self.assertEqual(len(suppressed), 0)

    def test_multiple_alerts_partial_suppression(self):
        engine = SuppressionEngine(cooldown_hours=24)
        a1 = self._make_alert("S00-DISCOVERY", "HIGH")
        a2 = self._make_alert("S01-HEALTH", "CRITICAL")
        prev_report = {"active_alerts": [a1], "suppressed_alerts": []}
        active, suppressed = engine.apply([a1, a2], prev_report)
        self.assertEqual(len(active), 1)
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(active[0]["stage_id"], "S01-HEALTH")

    def test_custom_cooldown_hours(self):
        engine = SuppressionEngine(cooldown_hours=1)
        alert = self._make_alert()
        prev_report = {"active_alerts": [alert], "suppressed_alerts": []}
        _, suppressed = engine.apply([alert], prev_report)
        rec = suppressed[0]
        self.assertIn("1", rec["reason"])  # mentions "1h"

    def test_previously_suppressed_still_in_cooldown(self):
        """Previously suppressed alerts (not active) still within cooldown window
        should still suppress."""
        engine = SuppressionEngine(cooldown_hours=24)
        alert = self._make_alert()
        now = _now_iso()
        expires = (datetime.now(timezone.utc) + timedelta(hours=23)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        prev_report = {
            "active_alerts": [],
            "suppressed_alerts": [{
                "alert_id": alert["alert_id"],
                "stage_id": alert["stage_id"],
                "severity": alert["severity"],
                "suppression_key": alert["suppression_key"],
                "reason": "test",
                "suppressed_at": now,
                "cooldown_expires_at": expires,
                "original_occurrence_count": 1,
            }],
        }
        active, suppressed = engine.apply([alert], prev_report)
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(len(active), 0)


# =========================================================================
# 5. TestEscalationEngine
# =========================================================================
class TestEscalationEngine(unittest.TestCase):
    """Test persistence-based severity upgrade via EscalationEngine."""

    def _make_alert(self, stage_id="S00-DISCOVERY", severity="LOW",
                    occurrence_count=1):
        now = _now_iso()
        return {
            "alert_id": _alert_id(stage_id, f"{severity} test"),
            "stage_id": stage_id,
            "stage_name": "Test",
            "severity": severity,
            "trigger_condition": "test",
            "cited_sources": [{"artifact": "test", "field_path": "t", "value": 0}],
            "current_value": 0.4,
            "threshold": 0.5,
            "remediation": {"action": "test", "command": "test", "rationale": "test",
                            "urgency": "INFORMATIONAL"},
            "routing": RoutingMetadataBuilder.route_for(stage_id, severity),
            "suppression_key": f"{stage_id}:{severity}",
            "first_seen": now,
            "last_seen": now,
            "occurrence_count": occurrence_count,
            "escalation_eligible": severity != "CRITICAL",
        }

    def test_no_escalation_without_previous(self):
        engine = EscalationEngine(threshold_runs=3)
        alert = self._make_alert(severity="LOW")
        updated, escalated = engine.apply([alert], None)
        self.assertEqual(len(escalated), 0)
        self.assertEqual(updated[0]["severity"], "LOW")

    def test_escalation_after_threshold(self):
        engine = EscalationEngine(threshold_runs=3)
        alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_alert = self._make_alert(severity="LOW", occurrence_count=2)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        updated, escalated = engine.apply([alert], prev_report)
        self.assertEqual(len(escalated), 1)
        self.assertEqual(updated[0]["severity"], "MEDIUM")
        self.assertEqual(escalated[0]["original_severity"], "LOW")
        self.assertEqual(escalated[0]["escalated_severity"], "MEDIUM")

    def test_no_escalation_below_threshold(self):
        engine = EscalationEngine(threshold_runs=3)
        alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        updated, escalated = engine.apply([alert], prev_report)
        self.assertEqual(len(escalated), 0)
        self.assertEqual(updated[0]["severity"], "LOW")

    def test_critical_cannot_escalate(self):
        engine = EscalationEngine(threshold_runs=1)
        alert = self._make_alert(severity="CRITICAL", occurrence_count=1)
        prev_alert = self._make_alert(severity="CRITICAL", occurrence_count=5)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        updated, escalated = engine.apply([alert], prev_report)
        self.assertEqual(len(escalated), 0)
        self.assertEqual(updated[0]["severity"], "CRITICAL")

    def test_low_to_medium_escalation(self):
        engine = EscalationEngine(threshold_runs=2)
        alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        updated, escalated = engine.apply([alert], prev_report)
        self.assertEqual(updated[0]["severity"], "MEDIUM")

    def test_medium_to_high_escalation(self):
        engine = EscalationEngine(threshold_runs=2)
        alert = self._make_alert(severity="MEDIUM", occurrence_count=1)
        prev_alert = self._make_alert(severity="MEDIUM", occurrence_count=1)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        updated, escalated = engine.apply([alert], prev_report)
        self.assertEqual(updated[0]["severity"], "HIGH")

    def test_high_to_critical_escalation(self):
        engine = EscalationEngine(threshold_runs=2)
        alert = self._make_alert(severity="HIGH", occurrence_count=1)
        prev_alert = self._make_alert(severity="HIGH", occurrence_count=1)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        updated, escalated = engine.apply([alert], prev_report)
        self.assertEqual(updated[0]["severity"], "CRITICAL")

    def test_escalation_record_structure(self):
        engine = EscalationEngine(threshold_runs=2)
        alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        _, escalated = engine.apply([alert], prev_report)
        rec = escalated[0]
        for field in ["alert_id", "stage_id", "original_severity",
                      "escalated_severity", "consecutive_runs", "escalated_at"]:
            self.assertIn(field, rec, f"Missing: {field}")

    def test_escalation_updates_routing(self):
        engine = EscalationEngine(threshold_runs=2)
        alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        updated, _ = engine.apply([alert], prev_report)
        # After escalation LOW->MEDIUM, dedup window should change
        self.assertEqual(updated[0]["severity"], "MEDIUM")
        self.assertEqual(updated[0]["routing"]["dedup_window_hours"],
                         RoutingMetadataBuilder.DEDUP_HOURS["MEDIUM"])

    def test_occurrence_count_carried_forward(self):
        engine = EscalationEngine(threshold_runs=5)
        alert = self._make_alert(severity="LOW", occurrence_count=1)
        prev_alert = self._make_alert(severity="LOW", occurrence_count=3)
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
            "alert_history": {"entries": []},
        }
        updated, _ = engine.apply([alert], prev_report)
        self.assertEqual(updated[0]["occurrence_count"], 4)


# =========================================================================
# 6. TestResolutionTracker
# =========================================================================
class TestResolutionTracker(unittest.TestCase):
    """Test which previous alerts are resolved."""

    def _make_alert(self, stage_id="S00-DISCOVERY", severity="HIGH"):
        now = _now_iso()
        return {
            "alert_id": _alert_id(stage_id, f"{severity} trigger"),
            "stage_id": stage_id,
            "severity": severity,
            "suppression_key": f"{stage_id}:{severity}",
            "first_seen": now,
            "last_seen": now,
            "occurrence_count": 1,
        }

    def test_no_resolved_without_previous(self):
        resolved = ResolutionTracker.find_resolved([], [], None)
        self.assertEqual(len(resolved), 0)

    def test_resolved_when_alert_disappears(self):
        prev_alert = self._make_alert("S00-DISCOVERY", "HIGH")
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
        }
        resolved = ResolutionTracker.find_resolved([], [], prev_report)
        self.assertEqual(len(resolved), 1)
        self.assertEqual(resolved[0]["stage_id"], "S00-DISCOVERY")

    def test_not_resolved_if_still_active(self):
        alert = self._make_alert("S00-DISCOVERY", "HIGH")
        prev_report = {
            "active_alerts": [alert],
            "escalation_state": {"escalated_alerts": []},
        }
        resolved = ResolutionTracker.find_resolved([alert], [], prev_report)
        self.assertEqual(len(resolved), 0)

    def test_not_resolved_if_suppressed(self):
        """Suppressed alerts are still present, not resolved."""
        alert = self._make_alert("S00-DISCOVERY", "HIGH")
        prev_report = {
            "active_alerts": [alert],
            "escalation_state": {"escalated_alerts": []},
        }
        suppressed = [{"alert_id": alert["alert_id"],
                        "stage_id": alert["stage_id"],
                        "severity": alert["severity"],
                        "suppression_key": alert["suppression_key"]}]
        resolved = ResolutionTracker.find_resolved([], suppressed, prev_report)
        self.assertEqual(len(resolved), 0)

    def test_resolved_record_structure(self):
        prev_alert = self._make_alert("S01-HEALTH", "CRITICAL")
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
        }
        resolved = ResolutionTracker.find_resolved([], [], prev_report)
        rec = resolved[0]
        for field in ["alert_id", "stage_id", "severity", "resolution_reason",
                      "resolved_at", "was_escalated"]:
            self.assertIn(field, rec, f"Missing: {field}")

    def test_was_escalated_true(self):
        prev_alert = self._make_alert("S01-HEALTH", "HIGH")
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {
                "escalated_alerts": [{"stage_id": "S01-HEALTH"}]
            },
        }
        resolved = ResolutionTracker.find_resolved([], [], prev_report)
        self.assertTrue(resolved[0]["was_escalated"])

    def test_was_escalated_false(self):
        prev_alert = self._make_alert("S01-HEALTH", "HIGH")
        prev_report = {
            "active_alerts": [prev_alert],
            "escalation_state": {"escalated_alerts": []},
        }
        resolved = ResolutionTracker.find_resolved([], [], prev_report)
        self.assertFalse(resolved[0]["was_escalated"])

    def test_multiple_resolved(self):
        a1 = self._make_alert("S00-DISCOVERY", "HIGH")
        a2 = self._make_alert("S01-HEALTH", "CRITICAL")
        prev_report = {
            "active_alerts": [a1, a2],
            "escalation_state": {"escalated_alerts": []},
        }
        resolved = ResolutionTracker.find_resolved([], [], prev_report)
        self.assertEqual(len(resolved), 2)


# =========================================================================
# 7. TestRoutingSummaryBuilder
# =========================================================================
class TestRoutingSummaryBuilder(unittest.TestCase):
    """Test routing summary aggregation."""

    def _make_alert(self, severity="HIGH", target="OPERATOR", channel="TRUST"):
        return {
            "severity": severity,
            "routing": {
                "target": target,
                "channel": channel,
                "dedup_window_hours": 6.0,
                "auto_resolve": False,
            },
        }

    def test_empty_alerts(self):
        result = RoutingSummaryBuilder.build([])
        self.assertEqual(result["total_active"], 0)
        self.assertIsNone(result["highest_severity"])
        self.assertEqual(result["by_severity"]["CRITICAL"], 0)

    def test_single_alert(self):
        alerts = [self._make_alert("CRITICAL", "BOTH", "MONITORING")]
        result = RoutingSummaryBuilder.build(alerts)
        self.assertEqual(result["total_active"], 1)
        self.assertEqual(result["highest_severity"], "CRITICAL")
        self.assertEqual(result["by_severity"]["CRITICAL"], 1)

    def test_by_severity_counts(self):
        alerts = [
            self._make_alert("CRITICAL"),
            self._make_alert("HIGH"),
            self._make_alert("HIGH"),
            self._make_alert("LOW"),
        ]
        result = RoutingSummaryBuilder.build(alerts)
        self.assertEqual(result["by_severity"]["CRITICAL"], 1)
        self.assertEqual(result["by_severity"]["HIGH"], 2)
        self.assertEqual(result["by_severity"]["LOW"], 1)
        self.assertEqual(result["by_severity"]["MEDIUM"], 0)

    def test_by_target_counts(self):
        alerts = [
            self._make_alert(target="OPERATOR"),
            self._make_alert(target="OPERATOR"),
            self._make_alert(target="CONSUMER"),
        ]
        result = RoutingSummaryBuilder.build(alerts)
        self.assertEqual(result["by_target"]["OPERATOR"], 2)
        self.assertEqual(result["by_target"]["CONSUMER"], 1)

    def test_by_channel_counts(self):
        alerts = [
            self._make_alert(channel="TRUST"),
            self._make_alert(channel="MONITORING"),
            self._make_alert(channel="TRUST"),
        ]
        result = RoutingSummaryBuilder.build(alerts)
        self.assertEqual(result["by_channel"]["TRUST"], 2)
        self.assertEqual(result["by_channel"]["MONITORING"], 1)

    def test_highest_severity_critical(self):
        alerts = [self._make_alert("LOW"), self._make_alert("CRITICAL")]
        result = RoutingSummaryBuilder.build(alerts)
        self.assertEqual(result["highest_severity"], "CRITICAL")

    def test_highest_severity_medium(self):
        alerts = [self._make_alert("LOW"), self._make_alert("MEDIUM")]
        result = RoutingSummaryBuilder.build(alerts)
        self.assertEqual(result["highest_severity"], "MEDIUM")

    def test_total_active_matches(self):
        alerts = [self._make_alert() for _ in range(5)]
        result = RoutingSummaryBuilder.build(alerts)
        self.assertEqual(result["total_active"], 5)


# =========================================================================
# 8. TestTopThreeBuilder
# =========================================================================
class TestTopThreeBuilder(unittest.TestCase):
    """Test top-3 prioritized actions selection."""

    def _make_alert(self, stage_id="S00-DISCOVERY", severity="HIGH"):
        return {
            "alert_id": _alert_id(stage_id, severity),
            "stage_id": stage_id,
            "severity": severity,
            "remediation": {
                "action": f"Fix {stage_id}",
                "command": f"python3 fix_{stage_id}.py",
                "rationale": "test",
                "urgency": "NEXT_CYCLE",
            },
        }

    def test_empty_alerts(self):
        result = TopThreeBuilder.build([])
        self.assertEqual(len(result), 0)

    def test_fewer_than_three(self):
        alerts = [self._make_alert("S00-DISCOVERY"), self._make_alert("S01-HEALTH")]
        result = TopThreeBuilder.build(alerts)
        self.assertEqual(len(result), 2)

    def test_exactly_three(self):
        alerts = [
            self._make_alert("S00-DISCOVERY"),
            self._make_alert("S01-HEALTH"),
            self._make_alert("S02-TRUST"),
        ]
        result = TopThreeBuilder.build(alerts)
        self.assertEqual(len(result), 3)

    def test_more_than_three_truncates(self):
        alerts = [self._make_alert(f"S0{i}-TEST") for i in range(5)]
        result = TopThreeBuilder.build(alerts)
        self.assertEqual(len(result), 3)

    def test_ranks_sequential(self):
        alerts = [self._make_alert(f"S0{i}-TEST") for i in range(3)]
        result = TopThreeBuilder.build(alerts)
        ranks = [a["rank"] for a in result]
        self.assertEqual(ranks, [1, 2, 3])

    def test_action_fields_present(self):
        alerts = [self._make_alert()]
        result = TopThreeBuilder.build(alerts)
        action = result[0]
        for field in ["rank", "alert_id", "stage_id", "severity",
                      "action_summary", "command", "expected_impact"]:
            self.assertIn(field, action, f"Missing: {field}")

    def test_expected_impact_populated(self):
        alerts = [self._make_alert("S04-BACKTEST")]
        result = TopThreeBuilder.build(alerts)
        self.assertTrue(len(result[0]["expected_impact"]) > 0)

    def test_same_severity_preserves_order(self):
        a1 = self._make_alert("S00-DISCOVERY", "HIGH")
        a2 = self._make_alert("S01-HEALTH", "HIGH")
        result = TopThreeBuilder.build([a1, a2])
        self.assertEqual(result[0]["stage_id"], "S00-DISCOVERY")
        self.assertEqual(result[1]["stage_id"], "S01-HEALTH")


# =========================================================================
# 9. TestAlertHistoryBuilder
# =========================================================================
class TestAlertHistoryBuilder(unittest.TestCase):
    """Test append-only alert history construction."""

    def _make_alert(self, stage_id="S00-DISCOVERY", severity="HIGH"):
        return {
            "alert_id": _alert_id(stage_id, severity),
            "stage_id": stage_id,
            "severity": severity,
        }

    def test_first_run(self):
        now = _now_iso()
        history = AlertHistoryBuilder.build(
            report_id="CAR-000000000000", now=now,
            active_alerts=[self._make_alert()], previous_report=None)
        self.assertEqual(history["total_entries"], 1)
        self.assertEqual(len(history["entries"]), 1)
        self.assertEqual(history["entries"][0]["run_index"], 0)
        self.assertEqual(history["first_run"], now)
        self.assertEqual(history["last_run"], now)

    def test_append_to_existing(self):
        now = _now_iso()
        prev_entry = {
            "run_index": 0,
            "run_timestamp": "2026-04-27T00:00:00Z",
            "report_id": "CAR-AABBCCDDEEFF",
            "total_active": 1,
            "highest_severity": "HIGH",
            "active_stage_ids": ["S00-DISCOVERY"],
            "entry_hash": "a" * 64,
        }
        prev_report = {"alert_history": {"entries": [prev_entry]}}
        history = AlertHistoryBuilder.build(
            report_id="CAR-112233445566", now=now,
            active_alerts=[self._make_alert()], previous_report=prev_report)
        self.assertEqual(history["total_entries"], 2)
        self.assertEqual(history["entries"][1]["run_index"], 1)
        self.assertEqual(history["first_run"], "2026-04-27T00:00:00Z")
        self.assertEqual(history["last_run"], now)

    def test_entry_hash_is_hex64(self):
        now = _now_iso()
        history = AlertHistoryBuilder.build(
            report_id="CAR-000000000000", now=now,
            active_alerts=[], previous_report=None)
        self.assertRegex(history["entries"][0]["entry_hash"], r"^[0-9a-f]{64}$")

    def test_entry_hash_deterministic(self):
        now = "2026-04-27T12:00:00Z"
        alerts = [self._make_alert()]
        h1 = AlertHistoryBuilder.build("CAR-000000000000", now, alerts, None)
        h2 = AlertHistoryBuilder.build("CAR-000000000000", now, alerts, None)
        self.assertEqual(h1["entries"][0]["entry_hash"],
                         h2["entries"][0]["entry_hash"])

    def test_active_stage_ids_populated(self):
        now = _now_iso()
        a1 = self._make_alert("S00-DISCOVERY")
        a2 = self._make_alert("S01-HEALTH")
        history = AlertHistoryBuilder.build(
            report_id="CAR-000000000000", now=now,
            active_alerts=[a1, a2], previous_report=None)
        stage_ids = history["entries"][0]["active_stage_ids"]
        self.assertIn("S00-DISCOVERY", stage_ids)
        self.assertIn("S01-HEALTH", stage_ids)

    def test_highest_severity_tracked(self):
        now = _now_iso()
        a1 = self._make_alert("S00-DISCOVERY", "LOW")
        a2 = self._make_alert("S01-HEALTH", "CRITICAL")
        history = AlertHistoryBuilder.build(
            report_id="CAR-000000000000", now=now,
            active_alerts=[a1, a2], previous_report=None)
        self.assertEqual(history["entries"][0]["highest_severity"], "CRITICAL")

    def test_no_active_alerts_highest_none(self):
        now = _now_iso()
        history = AlertHistoryBuilder.build(
            report_id="CAR-000000000000", now=now,
            active_alerts=[], previous_report=None)
        self.assertIsNone(history["entries"][0]["highest_severity"])

    def test_multiple_appends_preserve_order(self):
        entries = []
        prev = None
        for i in range(3):
            now = f"2026-04-2{7+i}T12:00:00Z"
            history = AlertHistoryBuilder.build(
                report_id=f"CAR-{i:012X}", now=now,
                active_alerts=[], previous_report=prev)
            prev = {"alert_history": history}
            entries = history["entries"]
        self.assertEqual(len(entries), 3)
        for i, entry in enumerate(entries):
            self.assertEqual(entry["run_index"], i)


# =========================================================================
# 10. TestHashChainBuilder
# =========================================================================
class TestHashChainBuilder(unittest.TestCase):
    """Test SHA-256 hash chain construction."""

    def _make_alert(self, stage_id="S00-DISCOVERY", severity="HIGH"):
        now = _now_iso()
        return {
            "alert_id": _alert_id(stage_id, severity),
            "stage_id": stage_id,
            "stage_name": "Test",
            "severity": severity,
            "trigger_condition": "test",
            "cited_sources": [{"artifact": "test", "field_path": "t", "value": 0}],
            "current_value": 0.4,
            "threshold": 0.5,
            "remediation": {"action": "t", "command": "t", "rationale": "t",
                            "urgency": "NEXT_CYCLE"},
            "routing": {"target": "OPERATOR", "channel": "TRUST",
                        "dedup_window_hours": 6.0, "auto_resolve": False},
            "suppression_key": f"{stage_id}:{severity}",
            "first_seen": now,
            "last_seen": now,
            "occurrence_count": 1,
            "escalation_eligible": True,
        }

    def test_alert_hashes_count(self):
        alerts = [self._make_alert("S00-DISCOVERY"), self._make_alert("S01-HEALTH")]
        hashes = HashChainBuilder.compute_alert_hashes(alerts)
        self.assertEqual(len(hashes), 2)

    def test_alert_hashes_are_hex64(self):
        alerts = [self._make_alert()]
        hashes = HashChainBuilder.compute_alert_hashes(alerts)
        self.assertRegex(hashes[0], r"^[0-9a-f]{64}$")

    def test_alert_hash_deterministic(self):
        alert = self._make_alert()
        h1 = HashChainBuilder.compute_alert_hashes([alert])
        h2 = HashChainBuilder.compute_alert_hashes([alert])
        self.assertEqual(h1[0], h2[0])

    def test_different_alerts_different_hashes(self):
        a1 = self._make_alert("S00-DISCOVERY")
        a2 = self._make_alert("S01-HEALTH")
        hashes = HashChainBuilder.compute_alert_hashes([a1, a2])
        self.assertNotEqual(hashes[0], hashes[1])

    def test_build_first_run(self):
        alerts = [self._make_alert()]
        chain = HashChainBuilder.build(alerts, None)
        self.assertEqual(chain["algorithm"], "SHA-256")
        self.assertIsNone(chain["previous_report_hash"])
        self.assertEqual(chain["chain_length"], 1)
        self.assertEqual(len(chain["alert_hashes"]), 1)

    def test_build_chained_run(self):
        prev_report = {
            "hash_chain": {
                "report_hash": "ab" * 32,
                "chain_length": 3,
            },
        }
        chain = HashChainBuilder.build([], prev_report)
        self.assertEqual(chain["previous_report_hash"], "ab" * 32)
        self.assertEqual(chain["chain_length"], 4)

    def test_content_hash_zero_then_fill(self):
        """Test that content hash computation zeros the right fields."""
        report = {
            "schema_version": "1.0.0",
            "meta": {"content_hash": "real_value", "report_id": "CAR-REAL"},
            "hash_chain": {"report_hash": "real_value"},
        }
        content_hash = HashChainBuilder.compute_content_hash(report)
        self.assertRegex(content_hash, r"^[0-9a-f]{64}$")
        # The report should have been mutated with zeros during computation
        self.assertEqual(report["meta"]["content_hash"], "0" * 64)
        self.assertEqual(report["hash_chain"]["report_hash"], "0" * 64)

    def test_content_hash_deterministic(self):
        r1 = {"schema_version": "1.0.0",
              "meta": {"content_hash": "x", "report_id": "Y"},
              "hash_chain": {"report_hash": "z"}}
        r2 = copy.deepcopy(r1)
        h1 = HashChainBuilder.compute_content_hash(r1)
        h2 = HashChainBuilder.compute_content_hash(r2)
        self.assertEqual(h1, h2)

    def test_empty_alerts_chain(self):
        chain = HashChainBuilder.build([], None)
        self.assertEqual(len(chain["alert_hashes"]), 0)
        self.assertEqual(chain["chain_length"], 1)

    def test_alert_hash_matches_manual_computation(self):
        alert = self._make_alert()
        canonical = json.dumps(alert, indent=2, sort_keys=True)
        expected = hashlib.sha256(canonical.encode()).hexdigest()
        actual = HashChainBuilder.compute_alert_hashes([alert])[0]
        self.assertEqual(actual, expected)


# =========================================================================
# 11. TestLimitationGenerator
# =========================================================================
class TestLimitationGenerator(unittest.TestCase):
    """Test static limitations generation."""

    def test_at_least_four_limitations(self):
        lims = LimitationGenerator.generate()
        self.assertGreaterEqual(len(lims), 4)

    def test_exactly_nine_limitations(self):
        lims = LimitationGenerator.generate()
        self.assertEqual(len(lims), 9)

    def test_unique_ids(self):
        lims = LimitationGenerator.generate()
        ids = [l["id"] for l in lims]
        self.assertEqual(len(ids), len(set(ids)))

    def test_id_format(self):
        lims = LimitationGenerator.generate()
        for lim in lims:
            self.assertRegex(lim["id"], r"^L\d+$")

    def test_bias_direction_valid(self):
        valid = {"OVER_ALERTING", "UNDER_ALERTING", "INDETERMINATE"}
        lims = LimitationGenerator.generate()
        for lim in lims:
            self.assertIn(lim["bias_direction"], valid)

    def test_bias_magnitude_valid(self):
        valid = {"LOW", "MODERATE", "HIGH"}
        lims = LimitationGenerator.generate()
        for lim in lims:
            self.assertIn(lim["bias_magnitude"], valid)


# =========================================================================
# 12. TestReportBuilder
# =========================================================================
class TestReportBuilder(unittest.TestCase):
    """Test the full ReportBuilder orchestrator."""

    def test_build_from_fixtures(self):
        report = _build_report_from_fixtures()
        self.assertIsInstance(report, dict)
        self.assertEqual(report["schema_version"], "1.0.0")

    def test_meta_fields_present(self):
        report = _build_report_from_fixtures()
        meta = report["meta"]
        for field in ["report_id", "generated_at", "generator_version",
                      "content_hash", "pipeline_report_id", "monitoring_log_id",
                      "pipeline_verdict", "monitoring_status",
                      "total_alerts_evaluated", "total_alerts_active",
                      "total_alerts_suppressed", "total_alerts_resolved"]:
            self.assertIn(field, meta, f"Missing meta field: {field}")

    def test_report_id_format(self):
        report = _build_report_from_fixtures()
        self.assertRegex(report["meta"]["report_id"], r"^CAR-[A-F0-9]{12}$")

    def test_content_hash_valid(self):
        report = _build_report_from_fixtures()
        self.assertRegex(report["meta"]["content_hash"], r"^[0-9a-f]{64}$")

    def test_hash_chain_matches_content(self):
        report = _build_report_from_fixtures()
        self.assertEqual(report["hash_chain"]["report_hash"],
                         report["meta"]["content_hash"])

    def test_total_alerts_match_arrays(self):
        report = _build_report_from_fixtures()
        meta = report["meta"]
        self.assertEqual(meta["total_alerts_active"],
                         len(report["active_alerts"]))
        self.assertEqual(meta["total_alerts_suppressed"],
                         len(report["suppressed_alerts"]))
        self.assertEqual(meta["total_alerts_resolved"],
                         len(report["resolved_alerts"]))

    def test_top_level_keys(self):
        report = _build_report_from_fixtures()
        expected = {"schema_version", "meta", "active_alerts",
                    "suppressed_alerts", "resolved_alerts", "routing_summary",
                    "top_three_actions", "escalation_state", "alert_history",
                    "hash_chain", "limitations"}
        self.assertEqual(set(report.keys()), expected)

    def test_pipeline_verdict_extracted(self):
        report = _build_report_from_fixtures()
        self.assertEqual(report["meta"]["pipeline_verdict"], "NEEDS_WORK")

    def test_monitoring_status_extracted(self):
        report = _build_report_from_fixtures()
        self.assertEqual(report["meta"]["monitoring_status"], "HEALTHY")

    def test_content_hash_recomputation(self):
        """Verify zero-then-fill content hash is reproducible."""
        report = _build_report_from_fixtures()
        original_hash = report["meta"]["content_hash"]
        # Recompute
        report_copy = copy.deepcopy(report)
        report_copy["meta"]["content_hash"] = "0" * 64
        report_copy["meta"]["report_id"] = "CAR-000000000000"
        report_copy["hash_chain"]["report_hash"] = "0" * 64
        if report_copy["alert_history"]["entries"]:
            report_copy["alert_history"]["entries"][-1]["report_id"] = "CAR-000000000000"
        canonical = json.dumps(report_copy, indent=2, sort_keys=True)
        recomputed = hashlib.sha256(canonical.encode()).hexdigest()
        self.assertEqual(original_hash, recomputed)


# =========================================================================
# 13. TestVerifier
# =========================================================================
class TestVerifier(unittest.TestCase):
    """Test the AlertVerifier against valid and tampered reports."""

    def test_valid_report_passes(self):
        report = _build_report_from_fixtures()
        verifier = AlertVerifier(report)
        results = verifier.verify()
        failed = [r for r in results if not r["passed"]]
        total = len(results)
        passed = total - len(failed)
        pass_rate = (passed / total * 100) if total > 0 else 0
        grade = score_to_grade(pass_rate)
        self.assertIn(grade, ("A", "B"), f"Grade {grade}, {len(failed)} failures")

    def test_tampered_severity_detected(self):
        report = _build_report_from_fixtures()
        if report["active_alerts"]:
            report["active_alerts"][0]["severity"] = "INVALID"
        verifier = AlertVerifier(report)
        results = verifier.verify()
        failed_names = {r["name"] for r in results if not r["passed"]}
        self.assertTrue(any("severity" in n for n in failed_names))

    def test_removed_field_detected(self):
        report = _build_report_from_fixtures()
        del report["limitations"]
        verifier = AlertVerifier(report)
        results = verifier.verify()
        failed_names = {r["name"] for r in results if not r["passed"]}
        self.assertIn("has_limitations", failed_names)

    def test_corrupted_hash_detected(self):
        report = _build_report_from_fixtures()
        report["meta"]["content_hash"] = "bad" + report["meta"]["content_hash"][3:]
        verifier = AlertVerifier(report)
        results = verifier.verify()
        failed_names = {r["name"] for r in results if not r["passed"]}
        self.assertTrue(any("hash" in n.lower() for n in failed_names))

    def test_all_18_categories_present(self):
        """Build a report that exercises all 18 verifier categories by
        injecting suppressed and resolved entries into a valid report."""
        report = _build_report_from_fixtures()
        # The report already has active_alerts. Inject fake suppressed and
        # resolved entries so those categories fire too.
        now = _now_iso()
        report["suppressed_alerts"].append({
            "alert_id": "ALT-aabbccdd",
            "stage_id": "S00-DISCOVERY",
            "severity": "LOW",
            "suppression_key": "S00-DISCOVERY:LOW",
            "reason": "test suppression",
            "suppressed_at": now,
            "cooldown_expires_at": (
                datetime.now(timezone.utc) + timedelta(hours=24)
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "original_occurrence_count": 1,
        })
        report["meta"]["total_alerts_suppressed"] = len(report["suppressed_alerts"])
        report["resolved_alerts"].append({
            "alert_id": "ALT-deadbeef",
            "stage_id": "S12-MONITORING",
            "severity": "LOW",
            "resolution_reason": "test resolution",
            "resolved_at": now,
            "was_escalated": False,
        })
        report["meta"]["total_alerts_resolved"] = len(report["resolved_alerts"])
        # Recompute content hash so hash_chain_logic checks still work
        report["meta"]["report_id"] = "CAR-000000000000"
        report["meta"]["content_hash"] = "0" * 64
        report["hash_chain"]["report_hash"] = "0" * 64
        if report["alert_history"]["entries"]:
            report["alert_history"]["entries"][-1]["report_id"] = "CAR-000000000000"
        canonical = json.dumps(report, indent=2, sort_keys=True)
        content_hash = hashlib.sha256(canonical.encode()).hexdigest()
        report["meta"]["content_hash"] = content_hash
        report["meta"]["report_id"] = _report_id(content_hash)
        report["hash_chain"]["report_hash"] = content_hash
        if report["alert_history"]["entries"]:
            report["alert_history"]["entries"][-1]["report_id"] = report["meta"]["report_id"]
        # Verify
        verifier = AlertVerifier(report)
        results = verifier.verify()
        categories_seen = {r["category"] for r in results}
        for cat in AlertVerifier.CATEGORIES:
            self.assertIn(cat, categories_seen, f"Missing category: {cat}")

    def test_grade_computation_a(self):
        self.assertEqual(score_to_grade(100), "A")
        self.assertEqual(score_to_grade(99), "A")

    def test_grade_computation_b(self):
        self.assertEqual(score_to_grade(95), "B")
        self.assertEqual(score_to_grade(90), "B")

    def test_grade_computation_c(self):
        self.assertEqual(score_to_grade(80), "C")
        self.assertEqual(score_to_grade(75), "C")

    def test_grade_computation_d(self):
        self.assertEqual(score_to_grade(60), "D")
        self.assertEqual(score_to_grade(50), "D")

    def test_grade_computation_f(self):
        self.assertEqual(score_to_grade(49), "F")
        self.assertEqual(score_to_grade(0), "F")

    def test_empty_report_fails(self):
        verifier = AlertVerifier({})
        results = verifier.verify()
        failed = [r for r in results if not r["passed"]]
        self.assertGreater(len(failed), 0)

    def test_total_checks_substantial(self):
        """The verifier should produce a substantial number of checks."""
        report = _build_report_from_fixtures()
        verifier = AlertVerifier(report)
        results = verifier.verify()
        self.assertGreater(len(results), 100)


# =========================================================================
# 14. TestCLI
# =========================================================================
class TestCLI(unittest.TestCase):
    """Test CLI invocation of route_alerts.py and verify_alerts.py."""

    def test_route_alerts_missing_args(self):
        result = subprocess.run(
            [sys.executable, os.path.join(PROJECT_ROOT, "route_alerts.py")],
            capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)

    def test_route_alerts_valid_run(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            outpath = f.name
        try:
            result = subprocess.run(
                [sys.executable, os.path.join(PROJECT_ROOT, "route_alerts.py"),
                 "--pipeline-report", PIPELINE_REPORT_PATH,
                 "--monitoring-log", MONITORING_LOG_PATH,
                 "-o", outpath],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.exists(outpath))
            with open(outpath) as f:
                report = json.load(f)
            self.assertEqual(report["schema_version"], "1.0.0")
        finally:
            if os.path.exists(outpath):
                os.unlink(outpath)

    def test_route_alerts_summary_flag(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            outpath = f.name
        try:
            result = subprocess.run(
                [sys.executable, os.path.join(PROJECT_ROOT, "route_alerts.py"),
                 "--pipeline-report", PIPELINE_REPORT_PATH,
                 "--monitoring-log", MONITORING_LOG_PATH,
                 "-o", outpath,
                 "--summary"],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            # --summary prints a one-liner to stdout containing report ID
            self.assertIn("CAR-", result.stdout)
        finally:
            if os.path.exists(outpath):
                os.unlink(outpath)

    def test_route_alerts_output_file_created(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            outpath = f.name
        os.unlink(outpath)  # Remove so we can verify it is created
        try:
            result = subprocess.run(
                [sys.executable, os.path.join(PROJECT_ROOT, "route_alerts.py"),
                 "--pipeline-report", PIPELINE_REPORT_PATH,
                 "--monitoring-log", MONITORING_LOG_PATH,
                 "-o", outpath],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.exists(outpath))
        finally:
            if os.path.exists(outpath):
                os.unlink(outpath)

    def test_verify_alerts_missing_args(self):
        result = subprocess.run(
            [sys.executable, os.path.join(PROJECT_ROOT, "verify_alerts.py")],
            capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)

    def test_verify_alerts_valid_report(self):
        """Generate a report and verify it."""
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            outpath = f.name
        try:
            # Generate
            subprocess.run(
                [sys.executable, os.path.join(PROJECT_ROOT, "route_alerts.py"),
                 "--pipeline-report", PIPELINE_REPORT_PATH,
                 "--monitoring-log", MONITORING_LOG_PATH,
                 "-o", outpath],
                capture_output=True, text=True, check=True)
            # Verify
            result = subprocess.run(
                [sys.executable, os.path.join(PROJECT_ROOT, "verify_alerts.py"),
                 outpath],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Grade:", result.stdout)
        finally:
            if os.path.exists(outpath):
                os.unlink(outpath)

    def test_verify_alerts_nonexistent_file(self):
        result = subprocess.run(
            [sys.executable, os.path.join(PROJECT_ROOT, "verify_alerts.py"),
             "/tmp/nonexistent_report_xyz.json"],
            capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)

    def test_route_alerts_custom_escalation_threshold(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            outpath = f.name
        try:
            result = subprocess.run(
                [sys.executable, os.path.join(PROJECT_ROOT, "route_alerts.py"),
                 "--pipeline-report", PIPELINE_REPORT_PATH,
                 "--monitoring-log", MONITORING_LOG_PATH,
                 "-o", outpath,
                 "--cooldown-hours", "12",
                 "--escalation-threshold", "5"],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(outpath) as f:
                report = json.load(f)
            self.assertEqual(
                report["escalation_state"]["persistence_threshold_runs"], 5)
        finally:
            if os.path.exists(outpath):
                os.unlink(outpath)


# =========================================================================
# 15. TestIntegration
# =========================================================================
class TestIntegration(unittest.TestCase):
    """End-to-end integration tests: generate then verify, delta testing."""

    def test_end_to_end_generate_then_verify(self):
        """Generate a report, then run verifier -- must get Grade A or B."""
        report = _build_report_from_fixtures()
        verifier = AlertVerifier(report)
        results = verifier.verify()
        total = len(results)
        passed = sum(1 for r in results if r["passed"])
        pass_rate = (passed / total * 100) if total > 0 else 0
        grade = score_to_grade(pass_rate)
        self.assertIn(grade, ("A", "B"),
                      f"Grade {grade} ({pass_rate:.1f}%), "
                      f"{total - passed} failed of {total}")

    def test_deterministic_output(self):
        """Two builds with same inputs at same time produce same hash."""
        pipeline = _load_pipeline_report()
        monitoring = _load_monitoring_log()
        with patch.object(route_alerts, '_now_iso',
                          return_value="2026-04-27T12:00:00Z"):
            r1 = ReportBuilder(pipeline, monitoring).build()
            r2 = ReportBuilder(pipeline, monitoring).build()
        self.assertEqual(r1["meta"]["content_hash"],
                         r2["meta"]["content_hash"])

    def test_previous_report_delta(self):
        """Running with a previous report should enable suppression/resolution."""
        pipeline = _load_pipeline_report()
        monitoring = _load_monitoring_log()
        report1 = ReportBuilder(pipeline, monitoring).build()
        report2 = ReportBuilder(pipeline, monitoring,
                                previous_report=report1).build()
        # With same inputs, alerts should be suppressed
        self.assertGreater(report2["meta"]["total_alerts_suppressed"], 0)

    def test_chain_length_increments(self):
        pipeline = _load_pipeline_report()
        monitoring = _load_monitoring_log()
        r1 = ReportBuilder(pipeline, monitoring).build()
        self.assertEqual(r1["hash_chain"]["chain_length"], 1)
        r2 = ReportBuilder(pipeline, monitoring, previous_report=r1).build()
        self.assertEqual(r2["hash_chain"]["chain_length"], 2)

    def test_previous_report_hash_linked(self):
        pipeline = _load_pipeline_report()
        monitoring = _load_monitoring_log()
        r1 = ReportBuilder(pipeline, monitoring).build()
        r2 = ReportBuilder(pipeline, monitoring, previous_report=r1).build()
        self.assertEqual(r2["hash_chain"]["previous_report_hash"],
                         r1["hash_chain"]["report_hash"])

    def test_history_appends_across_runs(self):
        pipeline = _load_pipeline_report()
        monitoring = _load_monitoring_log()
        r1 = ReportBuilder(pipeline, monitoring).build()
        r2 = ReportBuilder(pipeline, monitoring, previous_report=r1).build()
        self.assertEqual(r1["alert_history"]["total_entries"], 1)
        self.assertEqual(r2["alert_history"]["total_entries"], 2)

    def test_verify_example_report(self):
        """Verify the example report from the examples directory."""
        if not os.path.exists(EXAMPLE_REPORT_PATH):
            self.skipTest("Example report not found")
        report = _load_json(EXAMPLE_REPORT_PATH)
        verifier = AlertVerifier(report)
        results = verifier.verify()
        total = len(results)
        passed = sum(1 for r in results if r["passed"])
        pass_rate = (passed / total * 100) if total > 0 else 0
        grade = score_to_grade(pass_rate)
        self.assertIn(grade, ("A", "B", "C"),
                      f"Example report: Grade {grade} ({pass_rate:.1f}%)")

    def test_routing_metadata_builder_all_stages(self):
        """Verify RoutingMetadataBuilder covers all 13 stage IDs."""
        for ev in ALL_EVALUATORS:
            routing = RoutingMetadataBuilder.route_for(ev.stage_id, "HIGH")
            self.assertIn(routing["target"],
                          {"PRODUCER", "CONSUMER", "BOTH", "OPERATOR"})
            self.assertIn(routing["channel"],
                          {"PIPELINE", "MONITORING", "TRUST", "ACCEPTANCE",
                           "SIGNAL_QUALITY"})


# =========================================================================
# Additional edge case class to exceed 130 tests
# =========================================================================
class TestEdgeCases(unittest.TestCase):
    """Edge cases and boundary conditions."""

    def test_routing_metadata_dedup_hours(self):
        r = RoutingMetadataBuilder.route_for("S00-DISCOVERY", "CRITICAL")
        self.assertEqual(r["dedup_window_hours"], 1.0)
        r = RoutingMetadataBuilder.route_for("S00-DISCOVERY", "LOW")
        self.assertEqual(r["dedup_window_hours"], 24.0)

    def test_routing_metadata_auto_resolve(self):
        r = RoutingMetadataBuilder.route_for("S00-DISCOVERY", "CRITICAL")
        self.assertFalse(r["auto_resolve"])
        r = RoutingMetadataBuilder.route_for("S00-DISCOVERY", "LOW")
        self.assertTrue(r["auto_resolve"])

    def test_urgency_map_complete(self):
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            self.assertIn(sev, route_alerts.URGENCY_MAP)

    def test_severity_order_complete(self):
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            self.assertIn(sev, route_alerts.SEVERITY_ORDER)

    def test_severity_order_values(self):
        self.assertEqual(route_alerts.SEVERITY_ORDER["CRITICAL"], 0)
        self.assertEqual(route_alerts.SEVERITY_ORDER["LOW"], 3)

    def test_build_summary_line(self):
        report = _build_report_from_fixtures()
        line = route_alerts._build_summary_line(report)
        self.assertIn("CAR-", line)
        self.assertIn("active", line)

    def test_calibration_ece_from_verdict(self):
        """CalibrationEvaluator can parse ECE from verdict field."""
        stage = _make_stage("S06-CALIBRATION", score=0.99,
                            verdict="UNDIFFERENTIATED, ECE 0.15 high",
                            detail="no ECE here")
        ev = CalibrationEvaluator()
        alert = ev.evaluate(stage, _empty_monitoring())
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "HIGH")

    def test_acceptance_all_checks_passed(self):
        stage = _make_stage("S03-ACCEPTANCE", score=0.90,
                            detail="7/7 checks passed")
        ev = AcceptanceEvaluator()
        self.assertIsNone(ev.evaluate(stage, _empty_monitoring()))

    def test_tuner_all_drop_critical(self):
        stage = _make_stage("S05-TUNER", score=0.90,
                            detail="Actions: {'BTC': 'DROP', 'ETH': 'DROP', 'SOL': 'DROP', 'LINK': 'DROP'}")
        ev = TunerEvaluator()
        alert = ev.evaluate(stage, _empty_monitoring())
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "CRITICAL")

    def test_drift_low_accuracy_declining(self):
        stage = _make_stage("S07-DRIFT", score=0.90, verdict="OK")
        mon = {
            "entries": [{
                "cusum": {"alarm": False},
                "deltas": {"backtest_accuracy_delta": -0.05},
            }],
        }
        ev = DriftEvaluator()
        alert = ev.evaluate(stage, mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "LOW")

    def test_monitoring_low_grade_c(self):
        stage = _make_stage("S12-MONITORING", score=0.75, grade="C")
        ev = MonitoringEvaluator()
        alert = ev.evaluate(stage, _empty_monitoring())
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "LOW")

    def test_monitoring_medium_degrading(self):
        stage = _make_stage("S12-MONITORING", score=0.80, grade="B")
        mon = {
            "entries": [{
                "cusum": {"alarm": False},
                "ema_forecast": {"trend_direction": "DEGRADING"},
            }],
        }
        ev = MonitoringEvaluator()
        alert = ev.evaluate(stage, mon)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "MEDIUM")

    def test_adoption_blocked_medium(self):
        stage = _make_stage("S09-ADOPTION_LADDER", score=0.90,
                            verdict="BLOCKED at stage 3")
        ev = AdoptionEvaluator()
        alert = ev.evaluate(stage, _empty_monitoring())
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "MEDIUM")

    def test_simulator_medium_low_score(self):
        stage = _make_stage("S10-SIMULATOR", score=0.65)
        ev = SimulatorEvaluator()
        alert = ev.evaluate(stage, _empty_monitoring())
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "MEDIUM")

    def test_synthesizer_low_consensus(self):
        stage = _make_stage("S11-SYNTHESIZER", score=0.90,
                            detail="Consensus 80.0%, stability 99.0%")
        ev = SynthesizerEvaluator()
        alert = ev.evaluate(stage, _empty_monitoring())
        self.assertIsNotNone(alert)
        self.assertEqual(alert["severity"], "LOW")

    def test_verifier_tampered_routing_summary(self):
        report = _build_report_from_fixtures()
        report["routing_summary"]["total_active"] = 999
        verifier = AlertVerifier(report)
        results = verifier.verify()
        failed_names = {r["name"] for r in results if not r["passed"]}
        self.assertTrue(any("total_active" in n for n in failed_names))

    def test_verifier_wrong_alert_count_in_meta(self):
        report = _build_report_from_fixtures()
        report["meta"]["total_alerts_active"] = 999
        verifier = AlertVerifier(report)
        results = verifier.verify()
        failed_names = {r["name"] for r in results if not r["passed"]}
        self.assertTrue(any("total_active" in n for n in failed_names))


if __name__ == "__main__":
    unittest.main()
