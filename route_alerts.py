#!/usr/bin/env python3
"""
Consumer Alert Router (route_alerts.py)

Ingests a pipeline report and monitoring log, evaluates 13 pipeline stages
against severity-tiered thresholds, and produces a dated alert report with
severity-ranked alerts, suppression, escalation, remediation, routing
metadata, and SHA-256 hash chain.

Zero external dependencies -- stdlib only.

Usage:
    python3 route_alerts.py \
        --pipeline-report consumer_artifacts/pipeline_report.json \
        --monitoring-log consumer_artifacts/monitoring_log.json \
        -o alert_report.json \
        [--previous-report PREVIOUS.json] \
        [--cooldown-hours 24] \
        [--escalation-threshold 3] \
        [--summary]
"""

import abc
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

GENERATOR_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

URGENCY_MAP = {
    "CRITICAL": "IMMEDIATE",
    "HIGH": "NEXT_CYCLE",
    "MEDIUM": "SCHEDULED",
    "LOW": "INFORMATIONAL",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    """Return current UTC timestamp in ISO 8601 with Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(data: str) -> str:
    """Return lowercase hex SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _alert_id(stage_id: str, trigger: str) -> str:
    """Generate ALT-{8 hex} from stage_id + trigger."""
    digest = _sha256(stage_id + trigger)
    return f"ALT-{digest[:8]}"


def _report_id(content_hash: str) -> str:
    """Generate CAR-{12 hex} from content hash."""
    return f"CAR-{content_hash[:12].upper()}"


def _safe_get(d: Any, *keys: str, default: Any = None) -> Any:
    """Safely traverse nested dicts/lists."""
    current = d
    for k in keys:
        if isinstance(current, dict):
            current = current.get(k, default)
        else:
            return default
        if current is None:
            return default
    return current


def _get_latest_monitoring_entry(monitoring_log: Dict) -> Optional[Dict]:
    """Return the most recent entry from the monitoring log."""
    entries = monitoring_log.get("entries", [])
    if not entries:
        return None
    return entries[-1]


def _get_monitoring_tool_verdict(monitoring_log: Dict, tool: str) -> Optional[Dict]:
    """Get the latest tool verdict from the monitoring log."""
    entry = _get_latest_monitoring_entry(monitoring_log)
    if entry is None:
        return None
    return _safe_get(entry, "tool_verdicts", tool)


# ---------------------------------------------------------------------------
# StageEvaluator (abstract base)
# ---------------------------------------------------------------------------

class StageEvaluator(abc.ABC):
    """Abstract base class for pipeline stage evaluators.

    Each subclass inspects a specific pipeline stage and optional monitoring
    data to determine whether an alert condition is met. Returns the highest
    severity that triggers, or None if all clear.
    """

    stage_id: str = ""
    stage_name: str = ""

    @abc.abstractmethod
    def evaluate(
        self,
        pipeline_stage: Dict,
        monitoring_data: Dict,
    ) -> Optional[Dict]:
        """Evaluate a pipeline stage and return an alert_entry dict or None.

        Parameters
        ----------
        pipeline_stage : dict
            The stage object from pipeline_report.stages[].
        monitoring_data : dict
            The full monitoring log for cross-reference.

        Returns
        -------
        dict or None
            An alert_entry conforming to the schema, or None if no alert.
        """

    # -- shared helpers for subclasses --

    def _build_alert(
        self,
        severity: str,
        trigger: str,
        current_value: Any,
        threshold: Any,
        cited_sources: List[Dict],
        remediation: Dict,
        now: str,
    ) -> Dict:
        """Build a fully-formed alert_entry dict."""
        routing = RoutingMetadataBuilder.route_for(self.stage_id, severity)
        suppression_key = f"{self.stage_id}:{severity}"
        aid = _alert_id(self.stage_id, trigger)
        return {
            "alert_id": aid,
            "stage_id": self.stage_id,
            "stage_name": self.stage_name,
            "severity": severity,
            "trigger_condition": trigger,
            "cited_sources": cited_sources,
            "current_value": current_value,
            "threshold": threshold,
            "remediation": remediation,
            "routing": routing,
            "suppression_key": suppression_key,
            "first_seen": now,
            "last_seen": now,
            "occurrence_count": 1,
            "escalation_eligible": severity != "CRITICAL",
        }

    @staticmethod
    def _make_source(artifact: str, field_path: str, value: Any) -> Dict:
        """Create a cited_source entry."""
        return {"artifact": artifact, "field_path": field_path, "value": value}

    @staticmethod
    def _make_remediation(action: str, command: str, rationale: str, severity: str) -> Dict:
        """Create a remediation_action entry."""
        return {
            "action": action,
            "command": command,
            "rationale": rationale,
            "urgency": URGENCY_MAP.get(severity, "INFORMATIONAL"),
        }


# ---------------------------------------------------------------------------
# 13 Concrete Stage Evaluators
# ---------------------------------------------------------------------------

class DiscoveryEvaluator(StageEvaluator):
    """S00-DISCOVERY: Producer Discovery."""

    stage_id = "S00-DISCOVERY"
    stage_name = "Producer Discovery"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        now = _now_iso()
        sources = [self._make_source("pipeline_report.json", "stages[0].score", score)]
        cmd = "python3 discover_producers.py --registry registry.json -o discovery_result.json"

        if score < 0.30:
            sev = "CRITICAL"
            trigger = f"discovery score {score:.4f} < 0.30"
        elif score < 0.50:
            sev = "HIGH"
            trigger = f"discovery score {score:.4f} < 0.50"
        elif score < 0.70:
            sev = "MEDIUM"
            trigger = f"discovery score {score:.4f} < 0.70"
        elif score < 0.85:
            sev = "LOW"
            trigger = f"discovery score {score:.4f} < 0.85"
        else:
            return None

        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=score,
            threshold={"CRITICAL": 0.30, "HIGH": 0.50, "MEDIUM": 0.70, "LOW": 0.85}[sev],
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run producer discovery to refresh liveness and reputation",
                command=cmd,
                rationale=f"Discovery score {score:.4f} is below the {sev} threshold",
                severity=sev,
            ),
            now=now,
        )


class HealthEvaluator(StageEvaluator):
    """S01-HEALTH: Health Monitor."""

    stage_id = "S01-HEALTH"
    stage_name = "Health Monitor"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        status = pipeline_stage.get("status", "PASSED")
        now = _now_iso()
        sources = [
            self._make_source("pipeline_report.json", "stages[1].score", score),
            self._make_source("pipeline_report.json", "stages[1].status", status),
        ]
        cmd = "python3 check_health.py --proof-surface proof_surface.json --activity-feed activity_feed.json -o health_report.json"

        # Check monitoring for trend
        mon_health = _get_monitoring_tool_verdict(monitoring_data, "health")
        if mon_health:
            sources.append(self._make_source(
                "monitoring_log.json",
                "entries[-1].tool_verdicts.health.score",
                mon_health.get("score"),
            ))

        if score < 0.30 or status == "FAILED":
            sev = "CRITICAL"
            trigger = f"health score {score:.4f} < 0.30 or status {status}"
        elif score < 0.50:
            sev = "HIGH"
            trigger = f"health score {score:.4f} < 0.50"
        elif score < 0.70:
            sev = "MEDIUM"
            trigger = f"health score {score:.4f} < 0.70"
        else:
            # Check monitoring for downward trend
            latest = _get_latest_monitoring_entry(monitoring_data)
            if latest:
                delta = _safe_get(latest, "deltas", "health_score_delta")
                if delta is not None and delta < 0:
                    sev = "LOW"
                    trigger = f"health trending DOWN (delta {delta:+.5f}) in monitoring"
                    sources.append(self._make_source(
                        "monitoring_log.json",
                        "entries[-1].deltas.health_score_delta",
                        delta,
                    ))
                else:
                    return None
            else:
                return None

        threshold_val = {"CRITICAL": 0.30, "HIGH": 0.50, "MEDIUM": 0.70}.get(sev, "trending DOWN")
        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=score,
            threshold=threshold_val,
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run health check to refresh 6-dimension scoring",
                command=cmd,
                rationale=f"Health score {score:.4f} triggered {sev} alert",
                severity=sev,
            ),
            now=now,
        )


class TrustEvaluator(StageEvaluator):
    """S02-TRUST: Trust Gateway."""

    stage_id = "S02-TRUST"
    stage_name = "Trust Gateway"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        status = pipeline_stage.get("status", "PASSED")
        now = _now_iso()
        sources = [
            self._make_source("pipeline_report.json", "stages[2].score", score),
            self._make_source("pipeline_report.json", "stages[2].status", status),
        ]
        cmd = "python3 evaluate_trust.py --proof-surface proof_surface.json --health health_report.json -o trust_evaluation.json"

        if score < 0.30:
            sev = "CRITICAL"
            trigger = f"trust score {score:.4f} < 0.30"
        elif score < 0.50:
            sev = "HIGH"
            trigger = f"trust score {score:.4f} < 0.50"
        elif score < 0.70:
            sev = "MEDIUM"
            trigger = f"trust score {score:.4f} < 0.70 (status {status})"
        elif score < 0.85:
            sev = "LOW"
            trigger = f"trust score {score:.4f} < 0.85"
        else:
            return None

        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=score,
            threshold={"CRITICAL": 0.30, "HIGH": 0.50, "MEDIUM": 0.70, "LOW": 0.85}[sev],
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-evaluate trust gateway to update producer trust score",
                command=cmd,
                rationale=f"Trust score {score:.4f} is below the {sev} threshold",
                severity=sev,
            ),
            now=now,
        )


class AcceptanceEvaluator(StageEvaluator):
    """S03-ACCEPTANCE: Acceptance Test."""

    stage_id = "S03-ACCEPTANCE"
    stage_name = "Acceptance Test"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        status = pipeline_stage.get("status", "PASSED")
        verdict = pipeline_stage.get("verdict", "")
        now = _now_iso()
        sources = [
            self._make_source("pipeline_report.json", "stages[3].score", score),
            self._make_source("pipeline_report.json", "stages[3].status", status),
        ]
        cmd = "python3 acceptance_test.py --artifacts-dir consumer_artifacts -o acceptance_report.json"

        # Parse checks_failed from verdict or detail
        checks_failed = 0
        detail = pipeline_stage.get("detail", "")
        if "/" in detail:
            # e.g. "5/7 checks passed" -> 7 - 5 = 2
            for part in detail.split():
                if "/" in part:
                    try:
                        passed, total = part.split("/")
                        checks_failed = int(total) - int(passed)
                    except (ValueError, IndexError):
                        pass
                    break

        if status == "FAILED" or score < 0.30:
            sev = "CRITICAL"
            trigger = f"acceptance {status} or score {score:.4f} < 0.30"
        elif score < 0.50:
            sev = "HIGH"
            trigger = f"acceptance score {score:.4f} < 0.50"
        elif score < 0.70:
            sev = "MEDIUM"
            trigger = f"acceptance score {score:.4f} < 0.70"
        elif checks_failed > 0:
            sev = "LOW"
            trigger = f"acceptance has {checks_failed} check(s) failed"
            sources.append(self._make_source(
                "pipeline_report.json", "stages[3].detail", detail,
            ))
        else:
            return None

        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=score,
            threshold={"CRITICAL": 0.30, "HIGH": 0.50, "MEDIUM": 0.70, "LOW": "checks_failed > 0"}[sev],
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run acceptance test to verify integration readiness",
                command=cmd,
                rationale=f"Acceptance test triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


class BacktestEvaluator(StageEvaluator):
    """S04-BACKTEST: Consumer Backtest."""

    stage_id = "S04-BACKTEST"
    stage_name = "Consumer Backtest"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        status = pipeline_stage.get("status", "PASSED")
        now = _now_iso()
        # Score is best accuracy in this stage
        accuracy = score
        sources = [
            self._make_source("pipeline_report.json", "stages[4].score", score),
            self._make_source("pipeline_report.json", "stages[4].status", status),
        ]
        cmd = "python3 backtest_runner.py --signals resolved_signals.json -o backtest_report.json"

        # Cross-reference monitoring
        mon_bt = _get_monitoring_tool_verdict(monitoring_data, "backtest")
        if mon_bt:
            sources.append(self._make_source(
                "monitoring_log.json",
                "entries[-1].tool_verdicts.backtest.score",
                mon_bt.get("score"),
            ))

        if accuracy < 0.40:
            sev = "CRITICAL"
            trigger = f"backtest accuracy {accuracy:.4f} < 0.40"
        elif accuracy < 0.50:
            sev = "HIGH"
            trigger = f"backtest accuracy {accuracy:.4f} < 0.50 (status {status})"
        elif accuracy < 0.55:
            sev = "MEDIUM"
            trigger = f"backtest accuracy {accuracy:.4f} < 0.55"
        elif accuracy < 0.60:
            sev = "LOW"
            trigger = f"backtest accuracy {accuracy:.4f} < 0.60"
        else:
            return None

        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=accuracy,
            threshold={"CRITICAL": 0.40, "HIGH": 0.50, "MEDIUM": 0.55, "LOW": 0.60}[sev],
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run backtest with latest resolved signals",
                command=cmd,
                rationale=f"Backtest accuracy {accuracy:.4f} triggered {sev} alert",
                severity=sev,
            ),
            now=now,
        )


class TunerEvaluator(StageEvaluator):
    """S05-TUNER: Consumer Tuner."""

    stage_id = "S05-TUNER"
    stage_name = "Consumer Tuner"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        detail = pipeline_stage.get("detail", "")
        now = _now_iso()
        sources = [
            self._make_source("pipeline_report.json", "stages[5].score", score),
            self._make_source("pipeline_report.json", "stages[5].detail", detail),
        ]
        cmd = "python3 tune_consumer.py --backtest backtest_report.json --signals resolved_signals.json -o tuning_report.json"

        # Parse symbol actions from detail
        has_invert = "INVERT" in detail
        # Check if all symbols DROP
        all_drop = False
        if "Actions:" in detail or "actions:" in detail.lower():
            # Check if all values are DROP
            if "'DROP'" in detail or '"DROP"' in detail:
                # Count symbol mentions
                symbols = ["BTC", "ETH", "SOL", "LINK"]
                drop_count = sum(1 for s in symbols if f"'{s}': 'DROP'" in detail or f'"{s}": "DROP"' in detail)
                keep_count = sum(1 for s in symbols if f"'{s}': 'KEEP'" in detail or f'"{s}": "KEEP"' in detail)
                invert_count = sum(1 for s in symbols if f"'{s}': 'INVERT'" in detail or f'"{s}": "INVERT"' in detail)
                total_actions = drop_count + keep_count + invert_count
                if total_actions > 0 and drop_count == total_actions:
                    all_drop = True

        if all_drop:
            sev = "CRITICAL"
            trigger = "all symbols recommended DROP"
        elif score < 0.50:
            sev = "HIGH"
            trigger = f"tuner score {score:.4f} < 0.50"
        elif has_invert:
            sev = "MEDIUM"
            trigger = f"tuner recommends INVERT for one or more symbols"
        elif score < 0.85:
            sev = "LOW"
            trigger = f"tuner score {score:.4f} < 0.85"
        else:
            return None

        threshold_val = {"CRITICAL": "all DROP", "HIGH": 0.50, "MEDIUM": "any INVERT", "LOW": 0.85}[sev]
        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=score,
            threshold=threshold_val,
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run tuner with updated backtest data",
                command=cmd,
                rationale=f"Tuner triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


class CalibrationEvaluator(StageEvaluator):
    """S06-CALIBRATION: Confidence Calibrator."""

    stage_id = "S06-CALIBRATION"
    stage_name = "Confidence Calibrator"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        detail = pipeline_stage.get("detail", "")
        now = _now_iso()

        # Parse ECE from verdict or detail
        ece = None
        for part in detail.replace(",", " ").split():
            if part.startswith("0.") or part.startswith("1."):
                try:
                    candidate = float(part)
                    # ECE is typically small
                    if candidate < 1.0 and ece is None:
                        ece = candidate
                except ValueError:
                    pass
        # Try extracting from verdict field
        verdict_str = pipeline_stage.get("verdict", "")
        if ece is None and "ECE" in verdict_str:
            parts = verdict_str.split("ECE")
            if len(parts) > 1:
                for token in parts[1].replace(",", " ").split():
                    try:
                        ece = float(token)
                        break
                    except ValueError:
                        continue

        # Also check monitoring
        mon_cal = _get_monitoring_tool_verdict(monitoring_data, "calibration")
        sources = [
            self._make_source("pipeline_report.json", "stages[6].score", score),
            self._make_source("pipeline_report.json", "stages[6].verdict", verdict_str),
        ]
        if mon_cal:
            sources.append(self._make_source(
                "monitoring_log.json",
                "entries[-1].tool_verdicts.calibration.score",
                mon_cal.get("score"),
            ))

        cmd = "python3 calibrate_confidence.py --signals resolved_signals.json -o calibration_report.json"

        if ece is not None:
            if ece > 0.20:
                sev = "CRITICAL"
                trigger = f"calibration ECE {ece:.4f} > 0.20"
            elif ece > 0.10:
                sev = "HIGH"
                trigger = f"calibration ECE {ece:.4f} > 0.10"
            elif score < 0.85:
                sev = "MEDIUM"
                trigger = f"calibration score {score:.4f} < 0.85"
            elif ece > 0.05:
                sev = "LOW"
                trigger = f"calibration ECE {ece:.4f} > 0.05"
            else:
                return None
            threshold_val = {"CRITICAL": 0.20, "HIGH": 0.10, "MEDIUM": 0.85, "LOW": 0.05}[sev]
            current_val = ece if sev in ("CRITICAL", "HIGH", "LOW") else score
        else:
            # Fallback: use score only
            if score < 0.50:
                sev = "HIGH"
                trigger = f"calibration score {score:.4f} < 0.50"
            elif score < 0.85:
                sev = "MEDIUM"
                trigger = f"calibration score {score:.4f} < 0.85"
            else:
                return None
            threshold_val = {"HIGH": 0.50, "MEDIUM": 0.85}[sev]
            current_val = score

        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=current_val,
            threshold=threshold_val,
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run calibrator to update ECE and Brier decomposition",
                command=cmd,
                rationale=f"Calibration triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


class DriftEvaluator(StageEvaluator):
    """S07-DRIFT: Drift Monitor."""

    stage_id = "S07-DRIFT"
    stage_name = "Drift Monitor"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        verdict_str = pipeline_stage.get("verdict", "")
        detail = pipeline_stage.get("detail", "")
        now = _now_iso()
        sources = [
            self._make_source("pipeline_report.json", "stages[7].score", score),
            self._make_source("pipeline_report.json", "stages[7].verdict", verdict_str),
        ]
        cmd = "python3 monitor_drift.py --signals resolved_signals.json --baseline baseline.json -o drift_report.json"

        # Check monitoring CUSUM
        latest = _get_latest_monitoring_entry(monitoring_data)
        cusum_alarm = False
        if latest:
            cusum = latest.get("cusum", {})
            cusum_alarm = cusum.get("alarm", False)
            sources.append(self._make_source(
                "monitoring_log.json",
                "entries[-1].cusum.alarm",
                cusum_alarm,
            ))

        # Parse drift severity from verdict
        drift_severity = "LOW"
        for sev_label in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if sev_label in verdict_str.upper() or sev_label in detail.upper():
                drift_severity = sev_label
                break

        # Check accuracy declining
        accuracy_declining = False
        if latest:
            bt_delta = _safe_get(latest, "deltas", "backtest_accuracy_delta")
            if bt_delta is not None and bt_delta < 0:
                accuracy_declining = True

        if cusum_alarm and drift_severity in ("HIGH", "CRITICAL"):
            sev = "CRITICAL"
            trigger = f"CUSUM alarm active with drift severity {drift_severity}"
        elif cusum_alarm:
            sev = "HIGH"
            trigger = "CUSUM alarm active in monitoring"
        elif drift_severity in ("MEDIUM", "HIGH", "CRITICAL"):
            sev = "MEDIUM"
            trigger = f"drift severity {drift_severity} detected"
        elif accuracy_declining:
            sev = "LOW"
            trigger = "accuracy declining in monitoring"
            sources.append(self._make_source(
                "monitoring_log.json",
                "entries[-1].deltas.backtest_accuracy_delta",
                _safe_get(latest, "deltas", "backtest_accuracy_delta"),
            ))
        else:
            return None

        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=score,
            threshold={"CRITICAL": "CUSUM + HIGH", "HIGH": "CUSUM alarm", "MEDIUM": "severity MEDIUM+", "LOW": "accuracy declining"}[sev],
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run drift monitor to update CUSUM and SPRT detection",
                command=cmd,
                rationale=f"Drift triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


class ForensicsEvaluator(StageEvaluator):
    """S08-FORENSICS: Signal Forensics."""

    stage_id = "S08-FORENSICS"
    stage_name = "Signal Forensics"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        verdict_str = pipeline_stage.get("verdict", "")
        detail = pipeline_stage.get("detail", "")
        now = _now_iso()

        # Parse fate_change_rate from verdict/detail
        fate_change_rate = None
        # e.g. "51 fate changes (51%)" or "51% rate"
        for part in (verdict_str + " " + detail).split():
            if "%" in part:
                try:
                    pct = float(part.replace("%)", "").replace("%(", "").replace("%", ""))
                    fate_change_rate = pct / 100.0
                    break
                except ValueError:
                    continue
        # Also try pattern like "51 fate changes (51%)"
        if fate_change_rate is None and "fate change" in detail.lower():
            match = re.search(r"(\d+)\s*fate\s*change", detail.lower())
            total_match = re.search(r"(\d+)\s*signals?\s*traced", detail.lower())
            if match and total_match:
                changes = int(match.group(1))
                total = int(total_match.group(1))
                if total > 0:
                    fate_change_rate = changes / total

        sources = [
            self._make_source("pipeline_report.json", "stages[8].score", score),
            self._make_source("pipeline_report.json", "stages[8].verdict", verdict_str),
        ]
        cmd = "python3 trace_signal.py --signals resolved_signals.json --routing routing_protocol.json -o forensic_report.json"

        if fate_change_rate is not None:
            if fate_change_rate > 0.50:
                sev = "CRITICAL"
                trigger = f"fate_change_rate {fate_change_rate:.2f} > 0.50"
            elif fate_change_rate > 0.30:
                sev = "HIGH"
                trigger = f"fate_change_rate {fate_change_rate:.2f} > 0.30"
            elif score < 0.70:
                sev = "MEDIUM"
                trigger = f"forensics score {score:.4f} < 0.70"
            elif score < 0.85:
                sev = "LOW"
                trigger = f"forensics score {score:.4f} < 0.85"
            else:
                return None
        else:
            if score < 0.70:
                sev = "MEDIUM"
                trigger = f"forensics score {score:.4f} < 0.70"
            elif score < 0.85:
                sev = "LOW"
                trigger = f"forensics score {score:.4f} < 0.85"
            else:
                return None

        current_val = fate_change_rate if fate_change_rate is not None and sev in ("CRITICAL", "HIGH") else score
        threshold_val = {"CRITICAL": 0.50, "HIGH": 0.30, "MEDIUM": 0.70, "LOW": 0.85}[sev]

        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=current_val,
            threshold=threshold_val,
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run signal forensics to trace fate-changing gates",
                command=cmd,
                rationale=f"Forensics triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


class AdoptionEvaluator(StageEvaluator):
    """S09-ADOPTION_LADDER: Adoption Ladder."""

    stage_id = "S09-ADOPTION_LADDER"
    stage_name = "Adoption Ladder"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        detail = pipeline_stage.get("detail", "")
        verdict_str = pipeline_stage.get("verdict", "")
        now = _now_iso()

        # Parse completion from detail (e.g. "Completion: 100%" or "100% complete")
        completion = score  # fallback
        match = re.search(r"(\d+)%\s*complete", detail + " " + verdict_str, re.IGNORECASE)
        if match:
            completion = int(match.group(1)) / 100.0
        else:
            match = re.search(r"Completion:\s*(\d+)%", detail + " " + verdict_str, re.IGNORECASE)
            if match:
                completion = int(match.group(1)) / 100.0

        # Check for BLOCKED
        is_blocked = "BLOCKED" in verdict_str.upper() or "BLOCKED" in detail.upper()

        sources = [
            self._make_source("pipeline_report.json", "stages[9].score", score),
            self._make_source("pipeline_report.json", "stages[9].verdict", verdict_str),
        ]
        cmd = "python3 climb_ladder.py --artifacts-dir consumer_artifacts -o adoption_ladder_report.json"

        if completion < 0.30:
            sev = "CRITICAL"
            trigger = f"adoption completion {completion:.2f} < 0.30"
        elif completion < 0.50:
            sev = "HIGH"
            trigger = f"adoption completion {completion:.2f} < 0.50"
        elif is_blocked:
            sev = "MEDIUM"
            trigger = "adoption stage BLOCKED"
        elif score < 0.85:
            sev = "LOW"
            trigger = f"adoption score {score:.4f} < 0.85"
        else:
            return None

        threshold_val = {"CRITICAL": 0.30, "HIGH": 0.50, "MEDIUM": "not BLOCKED", "LOW": 0.85}[sev]
        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=completion,
            threshold=threshold_val,
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-evaluate adoption ladder to identify blocking stage",
                command=cmd,
                rationale=f"Adoption ladder triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


class SimulatorEvaluator(StageEvaluator):
    """S10-SIMULATOR: Signal Simulator."""

    stage_id = "S10-SIMULATOR"
    stage_name = "Signal Simulator"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        status = pipeline_stage.get("status", "PASSED")
        detail = pipeline_stage.get("detail", "")
        verdict_str = pipeline_stage.get("verdict", "")
        now = _now_iso()
        best_accuracy = score  # score = best accuracy in simulator

        # Parse max_drawdown from detail if available
        max_drawdown = None
        dd_match = re.search(r"drawdown\s*[:\s]*(\d+(?:\.\d+))%", detail, re.IGNORECASE)
        if dd_match:
            max_drawdown = float(dd_match.group(1))

        sources = [
            self._make_source("pipeline_report.json", "stages[10].score", score),
            self._make_source("pipeline_report.json", "stages[10].status", status),
        ]
        cmd = "python3 simulate_signals.py --signals resolved_signals.json -o simulation_report.json"

        if best_accuracy < 0.40:
            sev = "CRITICAL"
            trigger = f"simulator best_accuracy {best_accuracy:.4f} < 0.40"
        elif best_accuracy < 0.50:
            sev = "HIGH"
            trigger = f"simulator best_accuracy {best_accuracy:.4f} < 0.50 (status {status})"
        elif max_drawdown is not None and max_drawdown > 30:
            sev = "MEDIUM"
            trigger = f"simulator max_drawdown {max_drawdown:.1f}% > 30%"
        elif score < 0.70:
            sev = "MEDIUM"
            trigger = f"simulator score {score:.4f} < 0.70"
        else:
            return None

        threshold_val = {"CRITICAL": 0.40, "HIGH": 0.50, "MEDIUM": 0.70, "LOW": 0.70}.get(sev, 0.70)
        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=best_accuracy,
            threshold=threshold_val,
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run signal simulator with updated strategy parameters",
                command=cmd,
                rationale=f"Simulator triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


class SynthesizerEvaluator(StageEvaluator):
    """S11-SYNTHESIZER: Decision Synthesizer."""

    stage_id = "S11-SYNTHESIZER"
    stage_name = "Decision Synthesizer"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        detail = pipeline_stage.get("detail", "")
        verdict_str = pipeline_stage.get("verdict", "")
        now = _now_iso()

        # Parse from detail: "integration mode FULL", "Consensus 87.5%", "stability 96.1%"
        integration_mode = "FULL"
        mode_match = re.search(r"[Mm]ode\s+(\w+)", detail + " " + verdict_str)
        if mode_match:
            integration_mode = mode_match.group(1).upper()

        consensus = None
        cons_match = re.search(r"[Cc]onsensus\s+(\d+(?:\.\d+))%", detail)
        if cons_match:
            consensus = float(cons_match.group(1)) / 100.0
        else:
            cons_match = re.search(r"consensus\s+(\d+(?:\.\d+))", verdict_str)
            if cons_match:
                consensus = float(cons_match.group(1))

        stability = None
        stab_match = re.search(r"[Ss]tability\s+(\d+(?:\.\d+))%", detail)
        if stab_match:
            stability = float(stab_match.group(1)) / 100.0

        sources = [
            self._make_source("pipeline_report.json", "stages[11].score", score),
            self._make_source("pipeline_report.json", "stages[11].detail", detail),
        ]
        cmd = "python3 synthesize_decision.py --artifacts-dir consumer_artifacts -o synthesis_report.json"

        if integration_mode == "ABORT":
            sev = "CRITICAL"
            trigger = "synthesizer integration_mode is ABORT"
        elif consensus is not None and consensus < 0.50:
            sev = "HIGH"
            trigger = f"synthesizer consensus {consensus:.3f} < 0.50"
        elif stability is not None and stability < 0.70:
            sev = "MEDIUM"
            trigger = f"synthesizer stability {stability:.3f} < 0.70"
        elif consensus is not None and consensus < 0.85:
            sev = "LOW"
            trigger = f"synthesizer consensus {consensus:.3f} < 0.85"
        else:
            return None

        threshold_val = {"CRITICAL": "not ABORT", "HIGH": 0.50, "MEDIUM": 0.70, "LOW": 0.85}[sev]
        current_val = consensus if consensus is not None else score
        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=current_val,
            threshold=threshold_val,
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run decision synthesizer to refresh conflict resolution",
                command=cmd,
                rationale=f"Synthesizer triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


class MonitoringEvaluator(StageEvaluator):
    """S12-MONITORING: Continuous Monitor."""

    stage_id = "S12-MONITORING"
    stage_name = "Continuous Monitor"

    def evaluate(self, pipeline_stage: Dict, monitoring_data: Dict) -> Optional[Dict]:
        score = pipeline_stage.get("score", 1.0)
        grade = pipeline_stage.get("grade", "A")
        detail = pipeline_stage.get("detail", "")
        now = _now_iso()

        sources = [
            self._make_source("pipeline_report.json", "stages[12].score", score),
            self._make_source("pipeline_report.json", "stages[12].grade", grade),
        ]
        cmd = "python3 monitor_consumer.py --artifacts-dir consumer_artifacts -o monitoring_log.json"

        # Check CUSUM alarm in monitoring
        latest = _get_latest_monitoring_entry(monitoring_data)
        cusum_alarm = False
        trend = "STABLE"
        if latest:
            cusum = latest.get("cusum", {})
            cusum_alarm = cusum.get("alarm", False)
            ema = latest.get("ema_forecast", {})
            trend = ema.get("trend_direction", "STABLE")
            sources.append(self._make_source(
                "monitoring_log.json",
                "entries[-1].cusum.alarm",
                cusum_alarm,
            ))
            sources.append(self._make_source(
                "monitoring_log.json",
                "entries[-1].ema_forecast.trend_direction",
                trend,
            ))

        if cusum_alarm:
            sev = "CRITICAL"
            trigger = "CUSUM alarm active in monitoring"
        elif grade in ("D", "F"):
            sev = "HIGH"
            trigger = f"monitoring grade {grade}"
        elif trend == "DEGRADING":
            sev = "MEDIUM"
            trigger = f"monitoring trend DEGRADING"
        elif grade == "C":
            sev = "LOW"
            trigger = f"monitoring grade C"
        else:
            return None

        threshold_val = {"CRITICAL": "no CUSUM alarm", "HIGH": "grade C+", "MEDIUM": "not DEGRADING", "LOW": "grade B+"}[sev]
        return self._build_alert(
            severity=sev,
            trigger=trigger,
            current_value=grade,
            threshold=threshold_val,
            cited_sources=sources,
            remediation=self._make_remediation(
                action="Re-run continuous monitor to update composite scoring",
                command=cmd,
                rationale=f"Monitoring triggered {sev} alert: {trigger}",
                severity=sev,
            ),
            now=now,
        )


# ---------------------------------------------------------------------------
# All evaluators registry
# ---------------------------------------------------------------------------

ALL_EVALUATORS: List[StageEvaluator] = [
    DiscoveryEvaluator(),
    HealthEvaluator(),
    TrustEvaluator(),
    AcceptanceEvaluator(),
    BacktestEvaluator(),
    TunerEvaluator(),
    CalibrationEvaluator(),
    DriftEvaluator(),
    ForensicsEvaluator(),
    AdoptionEvaluator(),
    SimulatorEvaluator(),
    SynthesizerEvaluator(),
    MonitoringEvaluator(),
]


# ---------------------------------------------------------------------------
# SeverityRanker
# ---------------------------------------------------------------------------

class SeverityRanker:
    """Order alerts by severity, then by score distance from threshold (worst first)."""

    @staticmethod
    def rank(alerts: List[Dict]) -> List[Dict]:
        """Sort alerts by severity (CRITICAL first), then by distance from threshold."""
        def sort_key(alert: Dict) -> Tuple[int, float]:
            sev_rank = SEVERITY_ORDER.get(alert["severity"], 4)
            # Distance: how far below the threshold the current value is
            current = alert.get("current_value")
            threshold = alert.get("threshold")
            if isinstance(current, (int, float)) and isinstance(threshold, (int, float)):
                distance = threshold - current  # higher = worse
            else:
                distance = 0.0
            return (sev_rank, -distance)

        return sorted(alerts, key=sort_key)


# ---------------------------------------------------------------------------
# SuppressionEngine
# ---------------------------------------------------------------------------

class SuppressionEngine:
    """Suppress alerts that match a previously active alert within cooldown window."""

    def __init__(self, cooldown_hours: float = 24.0):
        self.cooldown_hours = cooldown_hours

    def apply(
        self,
        alerts: List[Dict],
        previous_report: Optional[Dict],
    ) -> Tuple[List[Dict], List[Dict]]:
        """Partition alerts into active and suppressed.

        Parameters
        ----------
        alerts : list
            Candidate alerts from evaluators.
        previous_report : dict or None
            Previous alert report for suppression check.

        Returns
        -------
        (active, suppressed) : tuple of lists
        """
        if previous_report is None:
            return alerts, []

        now = _now_iso()
        now_dt = datetime.fromisoformat(now.replace("Z", "+00:00"))

        # Build set of active suppression keys from previous report
        prev_active = previous_report.get("active_alerts", [])
        prev_suppression_keys: Dict[str, Dict] = {}
        for pa in prev_active:
            key = pa.get("suppression_key", "")
            prev_suppression_keys[key] = pa

        # Also include previously suppressed (still in cooldown)
        prev_suppressed = previous_report.get("suppressed_alerts", [])
        for ps in prev_suppressed:
            expires = ps.get("cooldown_expires_at", "")
            if expires:
                try:
                    exp_dt = datetime.fromisoformat(expires.replace("Z", "+00:00"))
                    if exp_dt > now_dt:
                        key = ps.get("suppression_key", "")
                        if key not in prev_suppression_keys:
                            prev_suppression_keys[key] = ps
                except (ValueError, TypeError):
                    pass

        active = []
        suppressed = []

        for alert in alerts:
            key = alert["suppression_key"]
            if key in prev_suppression_keys:
                prev = prev_suppression_keys[key]
                prev_last = prev.get("last_seen", prev.get("suppressed_at", ""))
                try:
                    prev_dt = datetime.fromisoformat(prev_last.replace("Z", "+00:00"))
                    hours_since = (now_dt - prev_dt).total_seconds() / 3600.0
                    if hours_since < self.cooldown_hours:
                        # Suppress
                        cooldown_exp = (now_dt + timedelta(hours=self.cooldown_hours)).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        )
                        suppressed.append({
                            "alert_id": alert["alert_id"],
                            "stage_id": alert["stage_id"],
                            "severity": alert["severity"],
                            "suppression_key": key,
                            "reason": f"Same alert active in previous report within {self.cooldown_hours}h cooldown",
                            "suppressed_at": now,
                            "cooldown_expires_at": cooldown_exp,
                            "original_occurrence_count": prev.get("occurrence_count", 1),
                        })
                        continue
                except (ValueError, TypeError):
                    pass
            active.append(alert)

        return active, suppressed


# ---------------------------------------------------------------------------
# EscalationEngine
# ---------------------------------------------------------------------------

class EscalationEngine:
    """Escalate alerts that persist across multiple consecutive runs."""

    ESCALATION_MAP = {"LOW": "MEDIUM", "MEDIUM": "HIGH", "HIGH": "CRITICAL"}

    def __init__(self, threshold_runs: int = 3):
        self.threshold_runs = threshold_runs

    def apply(
        self,
        active_alerts: List[Dict],
        previous_report: Optional[Dict],
    ) -> Tuple[List[Dict], List[Dict]]:
        """Check for escalation conditions and modify alerts in-place.

        Returns
        -------
        (updated_alerts, escalated_records) : tuple
            The updated alerts and the escalation record entries.
        """
        if previous_report is None:
            return active_alerts, []

        now = _now_iso()

        # Build persistence map from previous report
        prev_active = {a["suppression_key"]: a for a in previous_report.get("active_alerts", [])}
        prev_escalated = {
            e["stage_id"]: e
            for e in previous_report.get("escalation_state", {}).get("escalated_alerts", [])
        }

        # Track history entries to count consecutive runs
        prev_history = previous_report.get("alert_history", {}).get("entries", [])

        escalated_records = []
        updated = []

        for alert in active_alerts:
            key = alert["suppression_key"]
            stage_id = alert["stage_id"]
            consecutive = 1  # current run counts as 1

            # Count consecutive previous runs with the same stage active
            if prev_active.get(key):
                consecutive += prev_active[key].get("occurrence_count", 1)
                # Carry forward first_seen
                alert["first_seen"] = prev_active[key].get("first_seen", alert["first_seen"])
                alert["occurrence_count"] = consecutive
                alert["last_seen"] = now

            # Check if already escalated previously
            if stage_id in prev_escalated:
                consecutive = max(consecutive, prev_escalated[stage_id].get("consecutive_runs", 0) + 1)
                alert["occurrence_count"] = consecutive

            if consecutive >= self.threshold_runs and alert["severity"] != "CRITICAL":
                original_sev = alert["severity"]
                new_sev = self.ESCALATION_MAP.get(original_sev, original_sev)
                if new_sev != original_sev:
                    alert["severity"] = new_sev
                    alert["escalation_eligible"] = new_sev != "CRITICAL"
                    # Update routing for new severity
                    alert["routing"] = RoutingMetadataBuilder.route_for(stage_id, new_sev)
                    alert["suppression_key"] = f"{stage_id}:{new_sev}"
                    alert["remediation"]["urgency"] = URGENCY_MAP.get(new_sev, "INFORMATIONAL")
                    escalated_records.append({
                        "alert_id": alert["alert_id"],
                        "stage_id": stage_id,
                        "original_severity": original_sev,
                        "escalated_severity": new_sev,
                        "consecutive_runs": consecutive,
                        "escalated_at": now,
                    })

            updated.append(alert)

        return updated, escalated_records


# ---------------------------------------------------------------------------
# ResolutionTracker
# ---------------------------------------------------------------------------

class ResolutionTracker:
    """Track which previous alerts have been resolved (no longer triggered)."""

    @staticmethod
    def find_resolved(
        active_alerts: List[Dict],
        suppressed_alerts: List[Dict],
        previous_report: Optional[Dict],
    ) -> List[Dict]:
        """Compare current active + suppressed alerts against previous to find resolved.

        An alert is resolved only if it no longer triggers AND is not suppressed.
        A suppressed alert is still considered "present" -- just dedup'd.

        Parameters
        ----------
        active_alerts : list
            Currently active alerts.
        suppressed_alerts : list
            Currently suppressed alerts (still triggering but dedup'd).
        previous_report : dict or None
            Previous alert report.

        Returns
        -------
        list of resolved_record dicts
        """
        if previous_report is None:
            return []

        now = _now_iso()
        prev_active = previous_report.get("active_alerts", [])

        # Combine active and suppressed stage_ids to find truly resolved alerts
        current_stage_ids = {a["stage_id"] for a in active_alerts}
        suppressed_stage_ids = {a["stage_id"] for a in suppressed_alerts}
        all_present_stage_ids = current_stage_ids | suppressed_stage_ids

        current_keys = {a["suppression_key"] for a in active_alerts}
        suppressed_keys = {a["suppression_key"] for a in suppressed_alerts}
        all_present_keys = current_keys | suppressed_keys

        prev_escalated_ids = {
            e["stage_id"]
            for e in previous_report.get("escalation_state", {}).get("escalated_alerts", [])
        }

        resolved = []
        for pa in prev_active:
            key = pa["suppression_key"]
            stage_id = pa["stage_id"]
            if key not in all_present_keys and stage_id not in all_present_stage_ids:
                resolved.append({
                    "alert_id": pa["alert_id"],
                    "stage_id": pa["stage_id"],
                    "severity": pa["severity"],
                    "resolution_reason": "Alert condition no longer met in current evaluation",
                    "resolved_at": now,
                    "was_escalated": stage_id in prev_escalated_ids,
                })

        return resolved


# ---------------------------------------------------------------------------
# RoutingMetadataBuilder
# ---------------------------------------------------------------------------

class RoutingMetadataBuilder:
    """Assign routing target and channel based on stage and severity."""

    # Stage -> target mapping
    TARGET_MAP = {
        "S00-DISCOVERY": "OPERATOR",
        "S01-HEALTH": "PRODUCER",
        "S02-TRUST": "PRODUCER",
        "S03-ACCEPTANCE": "PRODUCER",
        "S04-BACKTEST": "CONSUMER",
        "S05-TUNER": "OPERATOR",
        "S06-CALIBRATION": "CONSUMER",
        "S07-DRIFT": "BOTH",
        "S08-FORENSICS": "BOTH",
        "S09-ADOPTION_LADDER": "OPERATOR",
        "S10-SIMULATOR": "CONSUMER",
        "S11-SYNTHESIZER": "OPERATOR",
        "S12-MONITORING": "OPERATOR",
    }

    # Stage -> channel mapping
    CHANNEL_MAP = {
        "S00-DISCOVERY": "TRUST",
        "S01-HEALTH": "TRUST",
        "S02-TRUST": "TRUST",
        "S03-ACCEPTANCE": "ACCEPTANCE",
        "S04-BACKTEST": "SIGNAL_QUALITY",
        "S05-TUNER": "SIGNAL_QUALITY",
        "S06-CALIBRATION": "SIGNAL_QUALITY",
        "S07-DRIFT": "MONITORING",
        "S08-FORENSICS": "MONITORING",
        "S09-ADOPTION_LADDER": "PIPELINE",
        "S10-SIMULATOR": "SIGNAL_QUALITY",
        "S11-SYNTHESIZER": "SIGNAL_QUALITY",
        "S12-MONITORING": "PIPELINE",
    }

    # Dedup window by severity
    DEDUP_HOURS = {
        "CRITICAL": 1.0,
        "HIGH": 6.0,
        "MEDIUM": 12.0,
        "LOW": 24.0,
    }

    @classmethod
    def route_for(cls, stage_id: str, severity: str) -> Dict:
        """Build routing metadata for a stage/severity pair."""
        return {
            "target": cls.TARGET_MAP.get(stage_id, "OPERATOR"),
            "channel": cls.CHANNEL_MAP.get(stage_id, "PIPELINE"),
            "dedup_window_hours": cls.DEDUP_HOURS.get(severity, 24.0),
            "auto_resolve": severity in ("LOW", "MEDIUM"),
        }


# ---------------------------------------------------------------------------
# TopThreeBuilder
# ---------------------------------------------------------------------------

class TopThreeBuilder:
    """Select top 3 active alerts and build prioritized actions."""

    # Stage-specific impact descriptions
    IMPACT_MAP = {
        "S00-DISCOVERY": "Improve producer visibility and liveness scoring",
        "S01-HEALTH": "Restore health composite and unblock downstream trust evaluation",
        "S02-TRUST": "Improve trust score and reduce consumer adoption friction",
        "S03-ACCEPTANCE": "Fix failing checks to achieve READY verdict",
        "S04-BACKTEST": "Improve historical accuracy validation for consumer confidence",
        "S05-TUNER": "Optimize symbol-level actions for better karma projection",
        "S06-CALIBRATION": "Reduce expected calibration error for more reliable confidence",
        "S07-DRIFT": "Clear drift alarms and confirm accuracy stability",
        "S08-FORENSICS": "Reduce fate-change rate and identify routing gate issues",
        "S09-ADOPTION_LADDER": "Unblock adoption progression toward TRUST stage",
        "S10-SIMULATOR": "Improve simulated strategy accuracy and reduce drawdown risk",
        "S11-SYNTHESIZER": "Restore consensus and stabilize integration mode",
        "S12-MONITORING": "Restore healthy monitoring trend and clear CUSUM alarms",
    }

    @classmethod
    def build(cls, active_alerts: List[Dict]) -> List[Dict]:
        """Return up to 3 prioritized action entries."""
        actions = []
        for i, alert in enumerate(active_alerts[:3]):
            stage_id = alert["stage_id"]
            actions.append({
                "rank": i + 1,
                "alert_id": alert["alert_id"],
                "stage_id": stage_id,
                "severity": alert["severity"],
                "action_summary": alert["remediation"]["action"],
                "command": alert["remediation"]["command"],
                "expected_impact": cls.IMPACT_MAP.get(stage_id, "Improve stage score and pipeline health"),
            })
        return actions


# ---------------------------------------------------------------------------
# RoutingSummaryBuilder
# ---------------------------------------------------------------------------

class RoutingSummaryBuilder:
    """Build aggregate counts for the routing summary."""

    @staticmethod
    def build(active_alerts: List[Dict]) -> Dict:
        """Compute routing summary from active alerts."""
        by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        by_target: Dict[str, int] = {}
        by_channel: Dict[str, int] = {}

        for alert in active_alerts:
            sev = alert["severity"]
            by_severity[sev] = by_severity.get(sev, 0) + 1
            target = alert["routing"]["target"]
            by_target[target] = by_target.get(target, 0) + 1
            channel = alert["routing"]["channel"]
            by_channel[channel] = by_channel.get(channel, 0) + 1

        total = len(active_alerts)
        highest = None
        if total > 0:
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                if by_severity.get(sev, 0) > 0:
                    highest = sev
                    break

        return {
            "by_severity": by_severity,
            "by_target": by_target,
            "by_channel": by_channel,
            "total_active": total,
            "highest_severity": highest,
        }


# ---------------------------------------------------------------------------
# LimitationGenerator
# ---------------------------------------------------------------------------

class LimitationGenerator:
    """Generate static limitations list."""

    LIMITATIONS = [
        {
            "id": "L01",
            "description": "Alert thresholds are static and not adapted to consumer risk tolerance -- a conservative consumer may want tighter thresholds while an aggressive one may accept looser bounds.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L02",
            "description": "Monitoring cross-reference is limited to the most recent entry in the monitoring log -- no multi-day trend analysis is performed for alert triggering.",
            "bias_direction": "UNDER_ALERTING",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L03",
            "description": "Suppression uses a fixed cooldown window -- may suppress legitimate re-occurrences of an alert that resolved and re-appeared within the cooldown period.",
            "bias_direction": "UNDER_ALERTING",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L04",
            "description": "Escalation requires a previous report via --previous-report flag -- the first run can never escalate alerts regardless of severity.",
            "bias_direction": "UNDER_ALERTING",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L05",
            "description": "Remediation commands assume standard toolkit installation paths and may need adjustment for non-standard deployment layouts.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L06",
            "description": "Routing targets are role-based defaults (PRODUCER, CONSUMER, OPERATOR, BOTH) -- actual organizational structure and responsibility mapping may differ.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L07",
            "description": "CUSUM and EMA signals from the monitoring log may lag actual regime changes by one or more monitoring cycles, delaying alert triggering.",
            "bias_direction": "UNDER_ALERTING",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L08",
            "description": "Forensics fate_change_rate is parsed from text fields and may be imprecise if the upstream report format changes.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L09",
            "description": "Backtest and simulator evaluators treat the pipeline score as best accuracy, which is correct for the current pipeline runner but may diverge if scoring methodology changes.",
            "bias_direction": "OVER_ALERTING",
            "bias_magnitude": "LOW",
        },
    ]

    @classmethod
    def generate(cls) -> List[Dict]:
        """Return the limitations list."""
        return list(cls.LIMITATIONS)


# ---------------------------------------------------------------------------
# HashChainBuilder
# ---------------------------------------------------------------------------

class HashChainBuilder:
    """Build SHA-256 hash chain for the report."""

    @staticmethod
    def compute_alert_hashes(active_alerts: List[Dict]) -> List[str]:
        """Compute per-alert SHA-256 hashes."""
        hashes = []
        for alert in active_alerts:
            canonical = json.dumps(alert, indent=2, sort_keys=True)
            hashes.append(_sha256(canonical))
        return hashes

    @staticmethod
    def compute_content_hash(report: Dict) -> str:
        """Compute content hash using zero-then-fill pattern.

        Sets content_hash and report_hash to all zeros, serializes,
        hashes, then fills in the real hash.
        """
        # Zero the fields
        report["meta"]["content_hash"] = "0" * 64
        report["hash_chain"]["report_hash"] = "0" * 64
        canonical = json.dumps(report, indent=2, sort_keys=True)
        content_hash = _sha256(canonical)
        return content_hash

    @staticmethod
    def build(
        active_alerts: List[Dict],
        previous_report: Optional[Dict],
    ) -> Dict:
        """Build hash_chain section (report_hash is filled later)."""
        alert_hashes = HashChainBuilder.compute_alert_hashes(active_alerts)
        prev_hash = None
        chain_length = 1
        if previous_report:
            prev_hash = previous_report.get("hash_chain", {}).get("report_hash")
            chain_length = previous_report.get("hash_chain", {}).get("chain_length", 0) + 1

        return {
            "algorithm": "SHA-256",
            "report_hash": "0" * 64,  # placeholder
            "previous_report_hash": prev_hash,
            "chain_length": chain_length,
            "alert_hashes": alert_hashes,
        }


# ---------------------------------------------------------------------------
# AlertHistoryBuilder
# ---------------------------------------------------------------------------

class AlertHistoryBuilder:
    """Build or extend the alert history section."""

    @staticmethod
    def build(
        report_id: str,
        now: str,
        active_alerts: List[Dict],
        previous_report: Optional[Dict],
    ) -> Dict:
        """Build alert_history from previous entries plus current run."""
        entries: List[Dict] = []
        if previous_report:
            prev_history = previous_report.get("alert_history", {})
            entries = list(prev_history.get("entries", []))

        run_index = len(entries)
        active_stage_ids = [a["stage_id"] for a in active_alerts]
        highest = None
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if any(a["severity"] == sev for a in active_alerts):
                highest = sev
                break

        entry_data = json.dumps({
            "run_index": run_index,
            "run_timestamp": now,
            "report_id": report_id,
            "total_active": len(active_alerts),
            "highest_severity": highest,
            "active_stage_ids": active_stage_ids,
        }, sort_keys=True)
        entry_hash = _sha256(entry_data)

        new_entry = {
            "run_index": run_index,
            "run_timestamp": now,
            "report_id": report_id,
            "total_active": len(active_alerts),
            "highest_severity": highest,
            "active_stage_ids": active_stage_ids,
            "entry_hash": entry_hash,
        }
        entries.append(new_entry)

        first_run = entries[0]["run_timestamp"]
        last_run = entries[-1]["run_timestamp"]

        return {
            "total_entries": len(entries),
            "entries": entries,
            "first_run": first_run,
            "last_run": last_run,
        }


# ---------------------------------------------------------------------------
# ReportBuilder (orchestrator)
# ---------------------------------------------------------------------------

class ReportBuilder:
    """Orchestrate all components to produce the final alert report."""

    def __init__(
        self,
        pipeline_report: Dict,
        monitoring_log: Dict,
        previous_report: Optional[Dict] = None,
        cooldown_hours: float = 24.0,
        escalation_threshold: int = 3,
    ):
        self.pipeline_report = pipeline_report
        self.monitoring_log = monitoring_log
        self.previous_report = previous_report
        self.cooldown_hours = cooldown_hours
        self.escalation_threshold = escalation_threshold

    def build(self) -> Dict:
        """Build the complete alert report.

        Steps:
        1. Evaluate all 13 stages
        2. Rank by severity
        3. Apply suppression
        4. Apply escalation
        5. Track resolutions
        6. Build routing summary, top 3, hash chain, history
        7. Compute content hash (zero-then-fill)

        Returns
        -------
        dict : The complete alert report conforming to alert_schema.json.
        """
        now = _now_iso()
        stages = self.pipeline_report.get("stages", [])

        # Build stage lookup by stage_id
        stage_map = {s["stage_id"]: s for s in stages}

        # Step 1: Evaluate all stages
        raw_alerts: List[Dict] = []
        total_evaluated = 0
        for evaluator in ALL_EVALUATORS:
            total_evaluated += 1
            stage_data = stage_map.get(evaluator.stage_id, {})
            if not stage_data:
                continue
            alert = evaluator.evaluate(stage_data, self.monitoring_log)
            if alert is not None:
                raw_alerts.append(alert)

        # Step 2: Rank by severity
        ranked_alerts = SeverityRanker.rank(raw_alerts)

        # Step 3: Apply suppression
        suppression = SuppressionEngine(cooldown_hours=self.cooldown_hours)
        active_alerts, suppressed_alerts = suppression.apply(ranked_alerts, self.previous_report)

        # Step 4: Apply escalation
        escalation = EscalationEngine(threshold_runs=self.escalation_threshold)
        active_alerts, escalated_records = escalation.apply(active_alerts, self.previous_report)

        # Re-rank after escalation may have changed severities
        active_alerts = SeverityRanker.rank(active_alerts)

        # Step 5: Track resolutions
        resolved_alerts = ResolutionTracker.find_resolved(
            active_alerts, suppressed_alerts, self.previous_report
        )

        # Step 6: Build supporting sections
        routing_summary = RoutingSummaryBuilder.build(active_alerts)
        top_three = TopThreeBuilder.build(active_alerts)
        limitations = LimitationGenerator.generate()

        # Hash chain (placeholder hash, filled after content_hash computation)
        hash_chain = HashChainBuilder.build(active_alerts, self.previous_report)

        # Escalation state
        escalation_state = {
            "escalation_policy": (
                f"Alerts persisting >= {self.escalation_threshold} consecutive runs "
                f"are escalated one severity level (LOW->MEDIUM->HIGH->CRITICAL). "
                f"CRITICAL cannot escalate further."
            ),
            "escalated_alerts": escalated_records,
            "total_escalated": len(escalated_records),
            "persistence_threshold_runs": self.escalation_threshold,
        }

        # Build temporary report ID from placeholder
        temp_report_id = "CAR-000000000000"

        # Alert history
        alert_history = AlertHistoryBuilder.build(
            report_id=temp_report_id,
            now=now,
            active_alerts=active_alerts,
            previous_report=self.previous_report,
        )

        # Pipeline metadata
        pipeline_verdict_decision = _safe_get(
            self.pipeline_report, "pipeline_verdict", "decision", default="NEEDS_WORK"
        )
        monitoring_status = _safe_get(
            self.monitoring_log, "summary", "current_status", default="UNKNOWN"
        )

        # Meta (content_hash placeholder)
        meta = {
            "report_id": temp_report_id,
            "generated_at": now,
            "generator_version": GENERATOR_VERSION,
            "content_hash": "0" * 64,
            "pipeline_report_id": _safe_get(
                self.pipeline_report, "meta", "report_id", default="UNKNOWN"
            ),
            "monitoring_log_id": _safe_get(
                self.monitoring_log, "log_meta", "log_id", default="UNKNOWN"
            ),
            "pipeline_verdict": pipeline_verdict_decision,
            "monitoring_status": monitoring_status,
            "total_alerts_evaluated": total_evaluated,
            "total_alerts_active": len(active_alerts),
            "total_alerts_suppressed": len(suppressed_alerts),
            "total_alerts_resolved": len(resolved_alerts),
        }

        # Assemble report
        report = {
            "schema_version": SCHEMA_VERSION,
            "meta": meta,
            "active_alerts": active_alerts,
            "suppressed_alerts": suppressed_alerts,
            "resolved_alerts": resolved_alerts,
            "routing_summary": routing_summary,
            "top_three_actions": top_three,
            "escalation_state": escalation_state,
            "alert_history": alert_history,
            "hash_chain": hash_chain,
            "limitations": limitations,
        }

        # Step 7: Compute content hash (zero-then-fill)
        content_hash = HashChainBuilder.compute_content_hash(report)

        # Fill in real hashes and report ID
        report_id = _report_id(content_hash)
        report["meta"]["content_hash"] = content_hash
        report["meta"]["report_id"] = report_id
        report["hash_chain"]["report_hash"] = content_hash

        # Update history entry with real report_id
        if report["alert_history"]["entries"]:
            report["alert_history"]["entries"][-1]["report_id"] = report_id

        return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_summary_line(report: Dict) -> str:
    """Build one-line summary string for --summary output."""
    report_id = report["meta"]["report_id"]
    total_active = report["meta"]["total_alerts_active"]
    total_suppressed = report["meta"]["total_alerts_suppressed"]
    total_escalated = report["escalation_state"]["total_escalated"]

    by_sev = report["routing_summary"]["by_severity"]
    sev_parts = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        count = by_sev.get(sev, 0)
        if count > 0:
            sev_parts.append(f"{count} {sev}")
    sev_str = ", ".join(sev_parts) if sev_parts else "none"

    top_action = "none"
    if report["top_three_actions"]:
        top = report["top_three_actions"][0]
        top_action = top["action_summary"].lower()

    return (
        f"[{report_id}] {total_active} active ({sev_str}) "
        f"| {total_suppressed} suppressed | {total_escalated} escalated "
        f"| top action: {top_action}"
    )


def main() -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Consumer Alert Router -- evaluate pipeline stages and produce alert report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 route_alerts.py \\\n"
            "    --pipeline-report consumer_artifacts/pipeline_report.json \\\n"
            "    --monitoring-log consumer_artifacts/monitoring_log.json \\\n"
            "    -o alert_report.json\n"
            "\n"
            "  python3 route_alerts.py \\\n"
            "    --pipeline-report consumer_artifacts/pipeline_report.json \\\n"
            "    --monitoring-log consumer_artifacts/monitoring_log.json \\\n"
            "    --previous-report alert_report_prev.json \\\n"
            "    --cooldown-hours 12 \\\n"
            "    --escalation-threshold 5 \\\n"
            "    -o alert_report.json --summary"
        ),
    )
    parser.add_argument(
        "--pipeline-report",
        required=True,
        help="Path to pipeline_report.json from pf-pipeline-runner",
    )
    parser.add_argument(
        "--monitoring-log",
        required=True,
        help="Path to monitoring_log.json from pf-continuous-monitor",
    )
    parser.add_argument(
        "-o", "--output",
        required=True,
        help="Output path for alert_report.json",
    )
    parser.add_argument(
        "--previous-report",
        default=None,
        help="Path to previous alert_report.json for suppression, escalation, and chaining",
    )
    parser.add_argument(
        "--cooldown-hours",
        type=float,
        default=24.0,
        help="Suppression cooldown window in hours (default: 24)",
    )
    parser.add_argument(
        "--escalation-threshold",
        type=int,
        default=3,
        help="Consecutive runs before escalation (default: 3)",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print one-line summary to stdout after generating report",
    )

    args = parser.parse_args()

    # Load inputs
    try:
        with open(args.pipeline_report, "r", encoding="utf-8") as f:
            pipeline_report = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Cannot load pipeline report: {exc}", file=sys.stderr)
        sys.exit(1)

    try:
        with open(args.monitoring_log, "r", encoding="utf-8") as f:
            monitoring_log = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Cannot load monitoring log: {exc}", file=sys.stderr)
        sys.exit(1)

    previous_report = None
    if args.previous_report:
        try:
            with open(args.previous_report, "r", encoding="utf-8") as f:
                previous_report = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: Cannot load previous report: {exc}", file=sys.stderr)
            sys.exit(1)

    # Build report
    builder = ReportBuilder(
        pipeline_report=pipeline_report,
        monitoring_log=monitoring_log,
        previous_report=previous_report,
        cooldown_hours=args.cooldown_hours,
        escalation_threshold=args.escalation_threshold,
    )
    report = builder.build()

    # Write output
    try:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, sort_keys=False)
            f.write("\n")
    except OSError as exc:
        print(f"ERROR: Cannot write output: {exc}", file=sys.stderr)
        sys.exit(1)

    # Summary
    if args.summary:
        print(_build_summary_line(report))

    # Report to stderr
    meta = report["meta"]
    print(
        f"Alert report generated: {meta['report_id']} "
        f"({meta['total_alerts_active']} active, "
        f"{meta['total_alerts_suppressed']} suppressed, "
        f"{meta['total_alerts_resolved']} resolved)",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
