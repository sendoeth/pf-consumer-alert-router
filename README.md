# pf-consumer-alert-router

Zero-dependency consumer alert router. Ingests a pipeline report and monitoring log, evaluates 13 pipeline stages against severity-tiered thresholds, and produces a dated alert report with severity-ranked alerts, suppression, escalation, remediation, routing metadata, hash-chained alert history, and top-three prioritized actions.

## Quick Start

```bash
# Generate alert report from pipeline report + monitoring log
python3 route_alerts.py \
  --pipeline-report consumer_artifacts/pipeline_report.json \
  --monitoring-log consumer_artifacts/monitoring_log.json \
  -o alert_report.json --summary

# Verify the report (717+ checks, 16 categories)
python3 verify_alerts.py alert_report.json

# Generate with suppression/escalation from previous run
python3 route_alerts.py \
  --pipeline-report consumer_artifacts/pipeline_report.json \
  --monitoring-log consumer_artifacts/monitoring_log.json \
  -o alert_report.json \
  --previous-report examples/alert_report.json \
  --cooldown-hours 24 \
  --escalation-threshold 3 \
  --summary

# Run tests
python3 -m pytest tests/test_alerts.py -v
```

## 13 Stage Evaluators

| # | Stage ID | Tool | What It Evaluates |
|---|----------|------|-------------------|
| 0 | S00-DISCOVERY | pf-discovery-protocol | Discovery score threshold |
| 1 | S01-HEALTH | pf-health-monitor | Health score + monitoring trend |
| 2 | S02-TRUST | pf-trust-gateway | Trust score + status degradation |
| 3 | S03-ACCEPTANCE | pf-acceptance-test | Failed check count |
| 4 | S04-BACKTEST | pf-consumer-backtest | Best accuracy threshold |
| 5 | S05-TUNER | pf-consumer-tuner | INVERT recommendation detection |
| 6 | S06-CALIBRATION | pf-consumer-calibrator | ECE calibration threshold |
| 7 | S07-DRIFT | pf-consumer-drift-monitor | Active drift alert detection |
| 8 | S08-FORENSICS | pf-signal-forensics | Fate-change rate threshold |
| 9 | S09-ADOPTION_LADDER | pf-consumer-adoption-ladder | Stage regression detection |
| 10 | S10-SIMULATOR | pf-signal-simulator | Simulator score threshold |
| 11 | S11-SYNTHESIZER | pf-decision-synthesizer | Conflict count threshold |
| 12 | S12-MONITORING | pf-continuous-monitor | Monitoring health/trend |

## Severity Levels

| Level | Urgency | Meaning |
|-------|---------|---------|
| CRITICAL | IMMEDIATE | Stage failure or dangerous metric (e.g., >50% fate changes) |
| HIGH | NEXT_CYCLE | Significant degradation requiring prompt attention |
| MEDIUM | SCHEDULED | Below-threshold score or status degradation |
| LOW | INFORMATIONAL | Minor threshold breach or trend concern |

## Routing Metadata

Each alert includes routing metadata:

| Field | Values | Purpose |
|-------|--------|---------|
| target | PRODUCER, CONSUMER, BOTH, OPERATOR | Who should act |
| channel | PIPELINE, MONITORING, TRUST, ACCEPTANCE, SIGNAL_QUALITY | Category |
| dedup_window_hours | 1-24 | Suppression window per severity |
| auto_resolve | true/false | Whether alert self-resolves when metric improves |

## Suppression Engine

Cooldown-based dedup using `suppression_key` (stage_id:severity):
- Alerts within the cooldown window of the same key are suppressed
- Configurable via `--cooldown-hours` (default: 24)
- Suppressed alerts are tracked in `suppressed_alerts` with cooldown expiry

## Escalation Engine

Persistence-based severity upgrade:
- Alerts persisting across `--escalation-threshold` consecutive runs (default: 3) are escalated
- LOW → MEDIUM → HIGH → CRITICAL
- Already-CRITICAL alerts are not escalated further
- Escalated alerts tracked in `escalation_state.escalated_alerts`

## Alert History

Append-only history with per-entry SHA-256 hashes:
- Each run appends a history entry with run_index, timestamp, report_id, active count, severity, stage IDs
- Entry hash chains the run data for tamper detection
- First and last run timestamps tracked

## Report Structure

```json
{
  "schema_version": "1.0.0",
  "meta": {
    "report_id": "CAR-7FC77E2F4C82",
    "generated_at": "2026-04-27T22:01:49Z",
    "content_hash": "7fc77e2f...",
    "pipeline_report_id": "CPR-3A22C1C0F1E4",
    "monitoring_log_id": "CML-654E5EE3C542",
    "pipeline_verdict": "NEEDS_WORK",
    "monitoring_status": "HEALTHY",
    "total_alerts_evaluated": 13,
    "total_alerts_active": 8,
    "total_alerts_suppressed": 0,
    "total_alerts_resolved": 0
  },
  "active_alerts": [
    {
      "alert_id": "ALT-547b5e6a",
      "stage_id": "S08-FORENSICS",
      "severity": "CRITICAL",
      "trigger_condition": "fate_change_rate 0.51 > 0.50",
      "cited_sources": [...],
      "remediation": { "action": "...", "command": "...", "urgency": "IMMEDIATE" },
      "routing": { "target": "BOTH", "channel": "MONITORING", "dedup_window_hours": 1.0 }
    }
  ],
  "suppressed_alerts": [],
  "resolved_alerts": [],
  "routing_summary": {
    "by_severity": { "CRITICAL": 1, "HIGH": 0, "MEDIUM": 3, "LOW": 4 },
    "by_target": { "BOTH": 1, "CONSUMER": 2, "PRODUCER": 3, "OPERATOR": 2 },
    "by_channel": { "MONITORING": 1, "SIGNAL_QUALITY": 3, "TRUST": 3, "ACCEPTANCE": 1 },
    "total_active": 8,
    "highest_severity": "CRITICAL"
  },
  "top_three_actions": [
    { "rank": 1, "stage_id": "S08-FORENSICS", "severity": "CRITICAL", "action_summary": "..." },
    { "rank": 2, "stage_id": "S10-SIMULATOR", "severity": "MEDIUM", "action_summary": "..." },
    { "rank": 3, "stage_id": "S02-TRUST", "severity": "MEDIUM", "action_summary": "..." }
  ],
  "escalation_state": { "escalation_policy": "...", "total_escalated": 0 },
  "alert_history": { "total_entries": 1, "entries": [...] },
  "hash_chain": { "algorithm": "SHA-256", "report_hash": "7fc77e2f...", "chain_length": 1 },
  "limitations": [...]
}
```

## Verifier

717+ checks across 16 categories:

| Category | Checks | What It Validates |
|----------|--------|-------------------|
| structure | 24 | Top-level fields, types, additionalProperties |
| version | 3 | Schema version format |
| meta | 13 | Report ID pattern, timestamps, hash, counts |
| active_alerts_structure | 329 | Alert fields, types, patterns per alert |
| active_alerts_logic | 112 | Enum values, cited sources, remediation |
| routing_summary_structure | 13 | Required fields, severity/target/channel maps |
| routing_summary_logic | 11 | Count consistency, highest severity |
| top_three_actions | 42 | Rank ordering, severity priority, max 3 |
| escalation_state | 8 | Policy, threshold, escalated alert structure |
| alert_history_structure | 9 | Entry fields, hash patterns |
| alert_history_logic | 7 | Run index ordering, timestamp ordering |
| hash_chain_structure | 6 | Algorithm, hash format |
| hash_chain_logic | 15 | Content hash recomputation, alert hash verification |
| limitations | 46 | Minimum 4, bias enums, unique IDs |
| cross_alert | 21 | Known stage IDs, unique alert IDs |
| severity_consistency | 58 | Severity-urgency coherence, score-severity coherence |

Grade: A >= 99%, B >= 90%, C >= 75%, D >= 50%, F < 50%

## Limitations

| ID | Description | Bias | Magnitude |
|----|-------------|------|-----------|
| L01 | Static thresholds not adapted to consumer risk tolerance | INDETERMINATE | MODERATE |
| L02 | Monitoring cross-reference limited to most recent entry | UNDER_ALERTING | MODERATE |
| L03 | Fixed cooldown window may suppress legitimate re-occurrences | UNDER_ALERTING | LOW |
| L04 | Escalation requires --previous-report; first run cannot escalate | UNDER_ALERTING | LOW |
| L05 | Remediation commands assume standard toolkit installation paths | INDETERMINATE | LOW |
| L06 | Routing targets are role-based defaults, not consumer-configured | INDETERMINATE | LOW |
| L07 | CUSUM/EMA signals from monitoring log may lag regime changes | UNDER_ALERTING | MODERATE |
| L08 | Forensics fate_change_rate parsed from text may be imprecise | INDETERMINATE | LOW |
| L09 | Backtest/simulator evaluators treat pipeline score as best accuracy | OVER_ALERTING | LOW |

## Files

| File | Lines | Purpose |
|------|-------|---------|
| route_alerts.py | 1,983 | Zero-dep router (15 classes, 13 evaluators) |
| verify_alerts.py | 1,877 | Zero-trust verifier (16 categories, 717+ checks) |
| alert_schema.json | 434 | JSON Schema draft 2020-12 (16 $defs) |
| tests/test_alerts.py | 177 tests | 16 classes, comprehensive coverage |
| consumer_artifacts/ | 2 files | Pipeline report + monitoring log fixtures |
| examples/alert_report.json | - | Dated report from real artifacts |
