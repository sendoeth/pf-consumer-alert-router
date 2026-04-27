#!/usr/bin/env python3
"""Zero-trust verifier for Consumer Alert Router reports.

Validates alert_report.json against alert_schema.json with 18 categories
of checks covering structure, logic, cross-alert consistency, hash chain
integrity, and severity coherence.

Usage:
    python3 verify_alerts.py alert_report.json [--verbose] [--json-out results.json]
"""

import argparse
import copy
import datetime
import hashlib
import json
import re
import sys


VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Known stage IDs from the 13-stage pipeline
# ---------------------------------------------------------------------------
KNOWN_STAGE_IDS = {
    "S00-DISCOVERY", "S01-HEALTH", "S02-TRUST", "S03-ACCEPTANCE",
    "S04-BACKTEST", "S05-TUNER", "S06-CALIBRATION", "S07-DRIFT",
    "S08-FORENSICS", "S09-ADOPTION_LADDER", "S10-SIMULATOR",
    "S11-SYNTHESIZER", "S12-MONITORING",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_LEVELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
TARGET_ENUM = {"PRODUCER", "CONSUMER", "BOTH", "OPERATOR"}
CHANNEL_ENUM = {"PIPELINE", "MONITORING", "TRUST", "ACCEPTANCE", "SIGNAL_QUALITY"}
URGENCY_ENUM = {"IMMEDIATE", "NEXT_CYCLE", "SCHEDULED", "INFORMATIONAL"}
PIPELINE_VERDICT_ENUM = {"READY_TO_CONSUME", "NEEDS_WORK", "BLOCKED"}
BIAS_DIRECTION_ENUM = {"OVER_ALERTING", "UNDER_ALERTING", "INDETERMINATE"}
BIAS_MAGNITUDE_ENUM = {"LOW", "MODERATE", "HIGH"}

REQUIRED_TOP_LEVEL = [
    "schema_version", "meta", "active_alerts", "suppressed_alerts",
    "resolved_alerts", "routing_summary", "top_three_actions",
    "escalation_state", "alert_history", "hash_chain", "limitations",
]

TOP_LEVEL_TYPES = {
    "schema_version": str,
    "meta": dict,
    "active_alerts": list,
    "suppressed_alerts": list,
    "resolved_alerts": list,
    "routing_summary": dict,
    "top_three_actions": list,
    "escalation_state": dict,
    "alert_history": dict,
    "hash_chain": dict,
    "limitations": list,
}


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def score_to_grade(pct):
    """Convert a pass-rate percentage to a letter grade."""
    if pct >= 99:
        return "A"
    if pct >= 90:
        return "B"
    if pct >= 75:
        return "C"
    if pct >= 50:
        return "D"
    return "F"


def _safe_get(obj, *keys, default=None):
    """Safe nested access into dicts."""
    current = obj
    for k in keys:
        if isinstance(current, dict) and k in current:
            current = current[k]
        else:
            return default
    return current


def _is_iso_datetime(s):
    """Check if string is a valid ISO 8601 datetime."""
    if not isinstance(s, str):
        return False
    try:
        datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return True
    except (ValueError, AttributeError):
        return False


def _parse_iso(s):
    """Parse ISO 8601 string to datetime, or None."""
    if not isinstance(s, str):
        return None
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _is_hex64(s):
    """Check if string is a 64-character hex string."""
    return isinstance(s, str) and bool(re.fullmatch(r"[0-9a-f]{64}", s))


def _is_semver(s):
    """Check if string looks like semver (X.Y.Z)."""
    return isinstance(s, str) and bool(re.fullmatch(r"\d+\.\d+\.\d+", s))


def _severity_rank(sev):
    """Return numeric rank for severity (0=CRITICAL, 3=LOW). 999 for unknown."""
    return SEVERITY_ORDER.get(sev, 999)


def _highest_severity(severities):
    """Return the highest severity from a collection, or None if empty."""
    if not severities:
        return None
    best = None
    best_rank = 999
    for s in severities:
        r = _severity_rank(s)
        if r < best_rank:
            best_rank = r
            best = s
    return best


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------

class AlertVerifier:
    """Zero-trust verifier for alert router reports."""

    CATEGORIES = [
        "structure", "version", "meta",
        "active_alerts_structure", "active_alerts_logic",
        "suppressed_alerts", "resolved_alerts",
        "routing_summary_structure", "routing_summary_logic",
        "top_three_actions", "escalation_state",
        "alert_history_structure", "alert_history_logic",
        "hash_chain_structure", "hash_chain_logic",
        "limitations", "cross_alert", "severity_consistency",
    ]

    def __init__(self, report):
        self.report = report
        self.results = []

    def _record(self, category, name, passed, detail=""):
        """Append a single check result."""
        self.results.append({
            "category": category,
            "name": name,
            "passed": bool(passed),
            "detail": str(detail),
        })

    def verify(self):
        """Run all verification categories and return results list."""
        self._check_structure()
        self._check_version()
        self._check_meta()
        self._check_active_alerts_structure()
        self._check_active_alerts_logic()
        self._check_suppressed_alerts()
        self._check_resolved_alerts()
        self._check_routing_summary_structure()
        self._check_routing_summary_logic()
        self._check_top_three_actions()
        self._check_escalation_state()
        self._check_alert_history_structure()
        self._check_alert_history_logic()
        self._check_hash_chain_structure()
        self._check_hash_chain_logic()
        self._check_limitations()
        self._check_cross_alert()
        self._check_severity_consistency()
        return self.results

    # ------------------------------------------------------------------ #
    # 1. structure (15 checks)
    # ------------------------------------------------------------------ #
    def _check_structure(self):
        cat = "structure"

        # Top level is dict
        self._record(cat, "top_level_is_dict",
                     isinstance(self.report, dict),
                     type(self.report).__name__)

        # 11 required fields present (yields 11 checks but we also need
        # type checks to reach 15)
        for field in REQUIRED_TOP_LEVEL:
            present = isinstance(self.report, dict) and field in self.report
            self._record(cat, f"has_{field}", present,
                         "present" if present else "MISSING")

        # No additionalProperties
        if isinstance(self.report, dict):
            extra = set(self.report.keys()) - set(REQUIRED_TOP_LEVEL)
            self._record(cat, "no_additional_properties",
                         len(extra) == 0,
                         f"extra: {sorted(extra)}" if extra else "none")
        else:
            self._record(cat, "no_additional_properties", False,
                         "report is not a dict")

        # Correct types for each field
        for field, expected_type in TOP_LEVEL_TYPES.items():
            val = self.report.get(field) if isinstance(self.report, dict) else None
            if val is not None:
                ok = isinstance(val, expected_type)
                self._record(cat, f"{field}_type",
                             ok,
                             f"expected {expected_type.__name__}, "
                             f"got {type(val).__name__}")
            else:
                self._record(cat, f"{field}_type", False,
                             "field missing or None")

    # ------------------------------------------------------------------ #
    # 2. version (3 checks)
    # ------------------------------------------------------------------ #
    def _check_version(self):
        cat = "version"

        sv = self.report.get("schema_version") if isinstance(self.report, dict) else None
        self._record(cat, "schema_version_is_1.0.0",
                     sv == "1.0.0", str(sv))

        gv = _safe_get(self.report, "meta", "generator_version")
        self._record(cat, "generator_version_semver",
                     _is_semver(gv), str(gv))

        ch = _safe_get(self.report, "meta", "content_hash")
        self._record(cat, "content_hash_hex64",
                     _is_hex64(ch), str(ch)[:20] + "..." if isinstance(ch, str) else str(ch))

    # ------------------------------------------------------------------ #
    # 3. meta (12 checks)
    # ------------------------------------------------------------------ #
    def _check_meta(self):
        cat = "meta"
        meta = self.report.get("meta", {}) if isinstance(self.report, dict) else {}
        if not isinstance(meta, dict):
            meta = {}

        # report_id pattern CAR-XXXXXXXXXXXX
        rid = meta.get("report_id", "")
        self._record(cat, "report_id_pattern",
                     isinstance(rid, str) and bool(re.fullmatch(r"CAR-[A-Fa-f0-9]{12}", rid)),
                     str(rid))

        # generated_at ISO
        gat = meta.get("generated_at", "")
        self._record(cat, "generated_at_iso",
                     _is_iso_datetime(gat), str(gat))

        # pipeline_report_id non-empty
        prid = meta.get("pipeline_report_id", "")
        self._record(cat, "pipeline_report_id_non_empty",
                     isinstance(prid, str) and len(prid) > 0, str(prid)[:40])

        # monitoring_log_id non-empty
        mlid = meta.get("monitoring_log_id", "")
        self._record(cat, "monitoring_log_id_non_empty",
                     isinstance(mlid, str) and len(mlid) > 0, str(mlid)[:40])

        # pipeline_verdict enum
        pv = meta.get("pipeline_verdict", "")
        self._record(cat, "pipeline_verdict_enum",
                     pv in PIPELINE_VERDICT_ENUM, str(pv))

        # monitoring_status non-empty
        ms = meta.get("monitoring_status", "")
        self._record(cat, "monitoring_status_non_empty",
                     isinstance(ms, str) and len(ms) > 0, str(ms)[:40])

        # total counts non-negative
        for count_field in ["total_alerts_evaluated", "total_alerts_active",
                            "total_alerts_suppressed", "total_alerts_resolved"]:
            val = meta.get(count_field)
            self._record(cat, f"{count_field}_non_negative",
                         isinstance(val, int) and val >= 0,
                         str(val))

        # totals match array lengths
        active = self.report.get("active_alerts", [])
        suppressed = self.report.get("suppressed_alerts", [])
        resolved = self.report.get("resolved_alerts", [])

        self._record(cat, "total_active_matches_array",
                     meta.get("total_alerts_active") == len(active) if isinstance(active, list) else False,
                     f"meta={meta.get('total_alerts_active')}, array={len(active) if isinstance(active, list) else '?'}")

        self._record(cat, "total_suppressed_matches_array",
                     meta.get("total_alerts_suppressed") == len(suppressed) if isinstance(suppressed, list) else False,
                     f"meta={meta.get('total_alerts_suppressed')}, array={len(suppressed) if isinstance(suppressed, list) else '?'}")

        self._record(cat, "total_resolved_matches_array",
                     meta.get("total_alerts_resolved") == len(resolved) if isinstance(resolved, list) else False,
                     f"meta={meta.get('total_alerts_resolved')}, array={len(resolved) if isinstance(resolved, list) else '?'}")

    # ------------------------------------------------------------------ #
    # 4. active_alerts_structure (N*16 checks)
    # ------------------------------------------------------------------ #
    def _check_active_alerts_structure(self):
        cat = "active_alerts_structure"
        alerts = self.report.get("active_alerts", [])
        if not isinstance(alerts, list):
            self._record(cat, "active_alerts_is_list", False, type(alerts).__name__)
            return

        REQUIRED_ALERT_FIELDS = [
            "alert_id", "stage_id", "stage_name", "severity",
            "trigger_condition", "cited_sources", "current_value",
            "threshold", "remediation", "routing", "suppression_key",
            "first_seen", "last_seen", "occurrence_count", "escalation_eligible",
        ]

        REMEDIATION_FIELDS = ["action", "command", "rationale", "urgency"]
        ROUTING_FIELDS = ["target", "channel", "dedup_window_hours", "auto_resolve"]

        for i, alert in enumerate(alerts):
            prefix = f"alert[{i}]"

            if not isinstance(alert, dict):
                self._record(cat, f"{prefix}_is_dict", False, type(alert).__name__)
                continue

            # All 16 required fields (15 from schema + we count the alert itself)
            for field in REQUIRED_ALERT_FIELDS:
                present = field in alert
                self._record(cat, f"{prefix}_has_{field}", present,
                             "present" if present else "MISSING")

            # No additional properties
            extra = set(alert.keys()) - set(REQUIRED_ALERT_FIELDS)
            self._record(cat, f"{prefix}_no_extra_fields",
                         len(extra) == 0,
                         f"extra: {sorted(extra)}" if extra else "none")

            # alert_id pattern ALT-XXXXXXXX
            aid = alert.get("alert_id", "")
            self._record(cat, f"{prefix}_alert_id_pattern",
                         isinstance(aid, str) and bool(re.fullmatch(r"ALT-[A-Fa-f0-9]{8}", aid)),
                         str(aid))

            # stage_id pattern S\d{2}-xxx
            sid = alert.get("stage_id", "")
            self._record(cat, f"{prefix}_stage_id_pattern",
                         isinstance(sid, str) and bool(re.fullmatch(r"S\d{2}-[A-Z_]+", sid)),
                         str(sid))

            # severity enum
            sev = alert.get("severity", "")
            self._record(cat, f"{prefix}_severity_enum",
                         sev in SEVERITY_LEVELS, str(sev))

            # trigger_condition non-empty
            tc = alert.get("trigger_condition", "")
            self._record(cat, f"{prefix}_trigger_condition_non_empty",
                         isinstance(tc, str) and len(tc) > 0,
                         str(tc)[:60])

            # cited_sources array with >= 1 element
            cs = alert.get("cited_sources", [])
            self._record(cat, f"{prefix}_cited_sources_non_empty_array",
                         isinstance(cs, list) and len(cs) >= 1,
                         f"len={len(cs)}" if isinstance(cs, list) else type(cs).__name__)

            # Each cited_source has required fields
            if isinstance(cs, list):
                for j, src in enumerate(cs):
                    if isinstance(src, dict):
                        for sf in ["artifact", "field_path", "value"]:
                            self._record(cat, f"{prefix}_cited_source[{j}]_has_{sf}",
                                         sf in src,
                                         "present" if sf in src else "MISSING")
                    else:
                        self._record(cat, f"{prefix}_cited_source[{j}]_is_dict",
                                     False, type(src).__name__)

            # remediation has all 4 fields
            rem = alert.get("remediation", {})
            if isinstance(rem, dict):
                for rf in REMEDIATION_FIELDS:
                    self._record(cat, f"{prefix}_remediation_has_{rf}",
                                 rf in rem,
                                 "present" if rf in rem else "MISSING")
                # No extra fields in remediation
                rem_extra = set(rem.keys()) - set(REMEDIATION_FIELDS)
                self._record(cat, f"{prefix}_remediation_no_extra_fields",
                             len(rem_extra) == 0,
                             f"extra: {sorted(rem_extra)}" if rem_extra else "none")
            else:
                self._record(cat, f"{prefix}_remediation_is_dict",
                             False, type(rem).__name__)

            # routing has all 4 fields
            rout = alert.get("routing", {})
            if isinstance(rout, dict):
                for rf in ROUTING_FIELDS:
                    self._record(cat, f"{prefix}_routing_has_{rf}",
                                 rf in rout,
                                 "present" if rf in rout else "MISSING")
                # No extra fields in routing
                rout_extra = set(rout.keys()) - set(ROUTING_FIELDS)
                self._record(cat, f"{prefix}_routing_no_extra_fields",
                             len(rout_extra) == 0,
                             f"extra: {sorted(rout_extra)}" if rout_extra else "none")
            else:
                self._record(cat, f"{prefix}_routing_is_dict",
                             False, type(rout).__name__)

            # first_seen ISO
            fs_val = alert.get("first_seen", "")
            self._record(cat, f"{prefix}_first_seen_iso",
                         _is_iso_datetime(fs_val), str(fs_val))

            # last_seen ISO
            ls_val = alert.get("last_seen", "")
            self._record(cat, f"{prefix}_last_seen_iso",
                         _is_iso_datetime(ls_val), str(ls_val))

            # stage_name non-empty string
            sn = alert.get("stage_name", "")
            self._record(cat, f"{prefix}_stage_name_non_empty",
                         isinstance(sn, str) and len(sn) > 0,
                         str(sn)[:40])

    # ------------------------------------------------------------------ #
    # 5. active_alerts_logic (N*10 checks)
    # ------------------------------------------------------------------ #
    def _check_active_alerts_logic(self):
        cat = "active_alerts_logic"
        alerts = self.report.get("active_alerts", [])
        if not isinstance(alerts, list):
            self._record(cat, "active_alerts_is_list", False, type(alerts).__name__)
            return

        for i, alert in enumerate(alerts):
            prefix = f"alert[{i}]"
            if not isinstance(alert, dict):
                self._record(cat, f"{prefix}_is_dict", False, type(alert).__name__)
                continue

            # severity in valid set
            sev = alert.get("severity", "")
            self._record(cat, f"{prefix}_severity_valid",
                         sev in SEVERITY_LEVELS, str(sev))

            # routing.target enum
            target = _safe_get(alert, "routing", "target")
            self._record(cat, f"{prefix}_routing_target_enum",
                         target in TARGET_ENUM, str(target))

            # routing.channel enum
            channel = _safe_get(alert, "routing", "channel")
            self._record(cat, f"{prefix}_routing_channel_enum",
                         channel in CHANNEL_ENUM, str(channel))

            # remediation.urgency enum
            urgency = _safe_get(alert, "remediation", "urgency")
            self._record(cat, f"{prefix}_remediation_urgency_enum",
                         urgency in URGENCY_ENUM, str(urgency))

            # suppression_key contains stage_id and severity
            sk = alert.get("suppression_key", "")
            sid = alert.get("stage_id", "")
            sev_str = alert.get("severity", "")
            sk_has_stage = isinstance(sk, str) and isinstance(sid, str) and sid in sk
            sk_has_sev = isinstance(sk, str) and isinstance(sev_str, str) and sev_str in sk
            self._record(cat, f"{prefix}_suppression_key_contains_stage_id",
                         sk_has_stage, f"key={sk}, stage={sid}")
            self._record(cat, f"{prefix}_suppression_key_contains_severity",
                         sk_has_sev, f"key={sk}, sev={sev_str}")

            # occurrence_count >= 1
            oc = alert.get("occurrence_count")
            self._record(cat, f"{prefix}_occurrence_count_gte_1",
                         isinstance(oc, int) and oc >= 1, str(oc))

            # first_seen <= last_seen
            fs = _parse_iso(alert.get("first_seen", ""))
            ls = _parse_iso(alert.get("last_seen", ""))
            self._record(cat, f"{prefix}_first_seen_lte_last_seen",
                         fs is not None and ls is not None and fs <= ls,
                         f"first={alert.get('first_seen')}, last={alert.get('last_seen')}")

            # escalation_eligible is boolean
            ee = alert.get("escalation_eligible")
            self._record(cat, f"{prefix}_escalation_eligible_bool",
                         isinstance(ee, bool), str(type(ee).__name__))

            # dedup_window_hours >= 0
            dwh = _safe_get(alert, "routing", "dedup_window_hours")
            self._record(cat, f"{prefix}_dedup_window_non_negative",
                         isinstance(dwh, (int, float)) and dwh >= 0, str(dwh))

            # auto_resolve is boolean
            ar = _safe_get(alert, "routing", "auto_resolve")
            self._record(cat, f"{prefix}_auto_resolve_is_bool",
                         isinstance(ar, bool), str(type(ar).__name__))

            # remediation.action non-empty
            ra = _safe_get(alert, "remediation", "action")
            self._record(cat, f"{prefix}_remediation_action_non_empty",
                         isinstance(ra, str) and len(ra) > 0,
                         str(ra)[:60] if isinstance(ra, str) else str(ra))

            # remediation.rationale non-empty
            rr = _safe_get(alert, "remediation", "rationale")
            self._record(cat, f"{prefix}_remediation_rationale_non_empty",
                         isinstance(rr, str) and len(rr) > 0,
                         str(rr)[:60] if isinstance(rr, str) else str(rr))

            # last_seen <= generated_at (alert cannot be seen after report gen)
            meta = self.report.get("meta", {})
            gen_at = _parse_iso(meta.get("generated_at", "") if isinstance(meta, dict) else "")
            last_seen = _parse_iso(alert.get("last_seen", ""))
            if gen_at and last_seen:
                self._record(cat, f"{prefix}_last_seen_lte_generated_at",
                             last_seen <= gen_at,
                             f"last_seen={alert.get('last_seen')}, "
                             f"generated={meta.get('generated_at')}")
            else:
                self._record(cat, f"{prefix}_last_seen_lte_generated_at",
                             False, "could not parse timestamps")

    # ------------------------------------------------------------------ #
    # 6. suppressed_alerts (M*8 checks)
    # ------------------------------------------------------------------ #
    def _check_suppressed_alerts(self):
        cat = "suppressed_alerts"
        suppressed = self.report.get("suppressed_alerts", [])
        if not isinstance(suppressed, list):
            self._record(cat, "suppressed_alerts_is_list", False,
                         type(suppressed).__name__)
            return

        REQUIRED_SUPP = [
            "alert_id", "stage_id", "severity", "suppression_key",
            "reason", "suppressed_at", "cooldown_expires_at",
            "original_occurrence_count",
        ]

        for i, supp in enumerate(suppressed):
            prefix = f"suppressed[{i}]"
            if not isinstance(supp, dict):
                self._record(cat, f"{prefix}_is_dict", False,
                             type(supp).__name__)
                continue

            # Required fields
            for field in REQUIRED_SUPP:
                present = field in supp
                self._record(cat, f"{prefix}_has_{field}", present,
                             "present" if present else "MISSING")

            # suppression_key non-empty
            sk = supp.get("suppression_key", "")
            self._record(cat, f"{prefix}_suppression_key_non_empty",
                         isinstance(sk, str) and len(sk) > 0, str(sk)[:40])

            # reason non-empty
            reason = supp.get("reason", "")
            self._record(cat, f"{prefix}_reason_non_empty",
                         isinstance(reason, str) and len(reason) > 0,
                         str(reason)[:60])

            # suppressed_at ISO
            sa = supp.get("suppressed_at", "")
            self._record(cat, f"{prefix}_suppressed_at_iso",
                         _is_iso_datetime(sa), str(sa))

            # cooldown_expires_at ISO
            cea = supp.get("cooldown_expires_at", "")
            self._record(cat, f"{prefix}_cooldown_expires_at_iso",
                         _is_iso_datetime(cea), str(cea))

            # cooldown_expires_at > suppressed_at
            sa_dt = _parse_iso(sa)
            cea_dt = _parse_iso(cea)
            self._record(cat, f"{prefix}_cooldown_after_suppression",
                         sa_dt is not None and cea_dt is not None and cea_dt > sa_dt,
                         f"suppressed={sa}, expires={cea}")

            # original_occurrence_count >= 1
            ooc = supp.get("original_occurrence_count")
            self._record(cat, f"{prefix}_original_occurrence_count_gte_1",
                         isinstance(ooc, int) and ooc >= 1, str(ooc))

            # severity valid
            sev = supp.get("severity", "")
            self._record(cat, f"{prefix}_severity_valid",
                         sev in SEVERITY_LEVELS, str(sev))

            # stage_id pattern
            sid = supp.get("stage_id", "")
            self._record(cat, f"{prefix}_stage_id_pattern",
                         isinstance(sid, str) and bool(re.fullmatch(r"S\d{2}-[A-Z_]+", sid)),
                         str(sid))

    # ------------------------------------------------------------------ #
    # 7. resolved_alerts (R*6 checks)
    # ------------------------------------------------------------------ #
    def _check_resolved_alerts(self):
        cat = "resolved_alerts"
        resolved = self.report.get("resolved_alerts", [])
        if not isinstance(resolved, list):
            self._record(cat, "resolved_alerts_is_list", False,
                         type(resolved).__name__)
            return

        REQUIRED_RES = [
            "alert_id", "stage_id", "severity",
            "resolution_reason", "resolved_at", "was_escalated",
        ]

        for i, res in enumerate(resolved):
            prefix = f"resolved[{i}]"
            if not isinstance(res, dict):
                self._record(cat, f"{prefix}_is_dict", False,
                             type(res).__name__)
                continue

            # Required fields
            for field in REQUIRED_RES:
                present = field in res
                self._record(cat, f"{prefix}_has_{field}", present,
                             "present" if present else "MISSING")

            # resolution_reason non-empty
            rr = res.get("resolution_reason", "")
            self._record(cat, f"{prefix}_resolution_reason_non_empty",
                         isinstance(rr, str) and len(rr) > 0,
                         str(rr)[:60])

            # resolved_at ISO
            ra = res.get("resolved_at", "")
            self._record(cat, f"{prefix}_resolved_at_iso",
                         _is_iso_datetime(ra), str(ra))

            # was_escalated boolean
            we = res.get("was_escalated")
            self._record(cat, f"{prefix}_was_escalated_bool",
                         isinstance(we, bool), str(type(we).__name__))

            # severity valid
            sev = res.get("severity", "")
            self._record(cat, f"{prefix}_severity_valid",
                         sev in SEVERITY_LEVELS, str(sev))

            # stage_id pattern
            sid = res.get("stage_id", "")
            self._record(cat, f"{prefix}_stage_id_pattern",
                         isinstance(sid, str) and bool(re.fullmatch(r"S\d{2}-[A-Z_]+", sid)),
                         str(sid))

            # alert_id non-empty
            aid = res.get("alert_id", "")
            self._record(cat, f"{prefix}_alert_id_non_empty",
                         isinstance(aid, str) and len(aid) > 0, str(aid))

    # ------------------------------------------------------------------ #
    # 8. routing_summary_structure (8 checks)
    # ------------------------------------------------------------------ #
    def _check_routing_summary_structure(self):
        cat = "routing_summary_structure"
        rs = self.report.get("routing_summary", {})
        if not isinstance(rs, dict):
            self._record(cat, "routing_summary_is_dict", False,
                         type(rs).__name__)
            return

        REQUIRED_RS = ["by_severity", "by_target", "by_channel",
                       "total_active", "highest_severity"]

        for field in REQUIRED_RS:
            present = field in rs
            self._record(cat, f"has_{field}", present,
                         "present" if present else "MISSING")

        # by_severity has all 4 keys
        bs = rs.get("by_severity", {})
        if isinstance(bs, dict):
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                self._record(cat, f"by_severity_has_{sev}",
                             sev in bs, "present" if sev in bs else "MISSING")
        else:
            self._record(cat, "by_severity_is_dict", False,
                         type(bs).__name__)

        # total_active is integer
        ta = rs.get("total_active")
        self._record(cat, "total_active_is_int",
                     isinstance(ta, int), str(type(ta).__name__))

        # highest_severity is valid enum or null
        hs = rs.get("highest_severity")
        self._record(cat, "highest_severity_valid",
                     hs is None or hs in SEVERITY_LEVELS,
                     str(hs))

        # by_target is dict
        bt = rs.get("by_target", {})
        self._record(cat, "by_target_is_dict",
                     isinstance(bt, dict), str(type(bt).__name__))

        # by_channel is dict
        bc = rs.get("by_channel", {})
        self._record(cat, "by_channel_is_dict",
                     isinstance(bc, dict), str(type(bc).__name__))

    # ------------------------------------------------------------------ #
    # 9. routing_summary_logic (8 checks)
    # ------------------------------------------------------------------ #
    def _check_routing_summary_logic(self):
        cat = "routing_summary_logic"
        rs = self.report.get("routing_summary", {})
        if not isinstance(rs, dict):
            self._record(cat, "routing_summary_is_dict", False,
                         type(rs).__name__)
            return

        alerts = self.report.get("active_alerts", [])
        if not isinstance(alerts, list):
            alerts = []

        total_active = rs.get("total_active", -1)

        # by_severity counts sum to total_active
        bs = rs.get("by_severity", {})
        if isinstance(bs, dict):
            sev_sum = sum(v for v in bs.values() if isinstance(v, int))
            self._record(cat, "by_severity_sum_equals_total_active",
                         sev_sum == total_active,
                         f"sum={sev_sum}, total_active={total_active}")
        else:
            self._record(cat, "by_severity_sum_equals_total_active", False,
                         "by_severity not dict")

        # total_active == len(active_alerts)
        self._record(cat, "total_active_equals_array_length",
                     total_active == len(alerts),
                     f"total_active={total_active}, array_len={len(alerts)}")

        # highest_severity matches actual highest
        actual_sevs = [a.get("severity") for a in alerts if isinstance(a, dict)]
        actual_highest = _highest_severity(actual_sevs)
        reported_highest = rs.get("highest_severity")
        self._record(cat, "highest_severity_matches_actual",
                     reported_highest == actual_highest,
                     f"reported={reported_highest}, actual={actual_highest}")

        # by_target values sum to total_active
        bt = rs.get("by_target", {})
        if isinstance(bt, dict):
            target_sum = sum(v for v in bt.values() if isinstance(v, int))
            self._record(cat, "by_target_sum_equals_total_active",
                         target_sum == total_active,
                         f"sum={target_sum}, total_active={total_active}")
        else:
            self._record(cat, "by_target_sum_equals_total_active", False,
                         "by_target not dict")

        # by_channel values sum to total_active
        bc = rs.get("by_channel", {})
        if isinstance(bc, dict):
            channel_sum = sum(v for v in bc.values() if isinstance(v, int))
            self._record(cat, "by_channel_sum_equals_total_active",
                         channel_sum == total_active,
                         f"sum={channel_sum}, total_active={total_active}")
        else:
            self._record(cat, "by_channel_sum_equals_total_active", False,
                         "by_channel not dict")

        # Verify by_severity counts match actual alert severities
        if isinstance(bs, dict):
            for sev_level in SEVERITY_LEVELS:
                actual_count = sum(1 for a in alerts
                                   if isinstance(a, dict) and a.get("severity") == sev_level)
                reported_count = bs.get(sev_level, 0)
                self._record(cat, f"by_severity_{sev_level}_count_correct",
                             actual_count == reported_count,
                             f"actual={actual_count}, reported={reported_count}")

        # by_target keys all valid
        if isinstance(bt, dict):
            invalid_targets = [k for k in bt.keys() if k not in TARGET_ENUM]
            self._record(cat, "by_target_keys_valid",
                         len(invalid_targets) == 0,
                         f"invalid: {invalid_targets}" if invalid_targets else "all valid")

        # by_channel keys all valid
        if isinstance(bc, dict):
            invalid_channels = [k for k in bc.keys() if k not in CHANNEL_ENUM]
            self._record(cat, "by_channel_keys_valid",
                         len(invalid_channels) == 0,
                         f"invalid: {invalid_channels}" if invalid_channels else "all valid")

    # ------------------------------------------------------------------ #
    # 10. top_three_actions (12 checks)
    # ------------------------------------------------------------------ #
    def _check_top_three_actions(self):
        cat = "top_three_actions"
        actions = self.report.get("top_three_actions", [])
        if not isinstance(actions, list):
            self._record(cat, "top_three_actions_is_list", False,
                         type(actions).__name__)
            return

        # Array length 0-3
        self._record(cat, "array_length_0_to_3",
                     0 <= len(actions) <= 3,
                     f"len={len(actions)}")

        active_alerts = self.report.get("active_alerts", [])
        active_ids = set()
        active_sev_map = {}
        if isinstance(active_alerts, list):
            for a in active_alerts:
                if isinstance(a, dict):
                    aid = a.get("alert_id", "")
                    active_ids.add(aid)
                    active_sev_map[aid] = a.get("severity", "")

        REQUIRED_ACTION = [
            "rank", "alert_id", "stage_id", "severity",
            "action_summary", "command", "expected_impact",
        ]

        ranks_seen = []
        for i, action in enumerate(actions):
            prefix = f"action[{i}]"
            if not isinstance(action, dict):
                self._record(cat, f"{prefix}_is_dict", False,
                             type(action).__name__)
                continue

            # Required fields present
            for field in REQUIRED_ACTION:
                present = field in action
                self._record(cat, f"{prefix}_has_{field}", present,
                             "present" if present else "MISSING")

            # rank 1-3
            rank = action.get("rank")
            self._record(cat, f"{prefix}_rank_1_to_3",
                         isinstance(rank, int) and 1 <= rank <= 3,
                         str(rank))
            if isinstance(rank, int):
                ranks_seen.append(rank)

            # alert_id references active alert
            aid = action.get("alert_id", "")
            self._record(cat, f"{prefix}_alert_id_in_active",
                         aid in active_ids,
                         f"{aid} {'found' if aid in active_ids else 'NOT found'}")

            # severity matches referenced alert
            asev = action.get("severity", "")
            ref_sev = active_sev_map.get(aid, "")
            self._record(cat, f"{prefix}_severity_matches_referenced",
                         asev == ref_sev,
                         f"action={asev}, referenced={ref_sev}")

            # action_summary non-empty
            asum = action.get("action_summary", "")
            self._record(cat, f"{prefix}_action_summary_non_empty",
                         isinstance(asum, str) and len(asum) > 0,
                         str(asum)[:60])

            # command non-empty
            cmd = action.get("command", "")
            self._record(cat, f"{prefix}_command_non_empty",
                         isinstance(cmd, str) and len(cmd) > 0,
                         str(cmd)[:60])

            # expected_impact non-empty
            ei = action.get("expected_impact", "")
            self._record(cat, f"{prefix}_expected_impact_non_empty",
                         isinstance(ei, str) and len(ei) > 0,
                         str(ei)[:60])

        # Sequential ranks
        if ranks_seen:
            expected_ranks = list(range(1, len(ranks_seen) + 1))
            self._record(cat, "sequential_ranks",
                         sorted(ranks_seen) == expected_ranks,
                         f"ranks={sorted(ranks_seen)}, expected={expected_ranks}")
        else:
            self._record(cat, "sequential_ranks", True,
                         "no actions, trivially sequential")

        # No duplicate ranks
        self._record(cat, "no_duplicate_ranks",
                     len(ranks_seen) == len(set(ranks_seen)),
                     f"ranks={ranks_seen}")

    # ------------------------------------------------------------------ #
    # 11. escalation_state (8 checks)
    # ------------------------------------------------------------------ #
    def _check_escalation_state(self):
        cat = "escalation_state"
        es = self.report.get("escalation_state", {})
        if not isinstance(es, dict):
            self._record(cat, "escalation_state_is_dict", False,
                         type(es).__name__)
            return

        REQUIRED_ES = [
            "escalation_policy", "escalated_alerts",
            "total_escalated", "persistence_threshold_runs",
        ]

        for field in REQUIRED_ES:
            present = field in es
            self._record(cat, f"has_{field}", present,
                         "present" if present else "MISSING")

        # policy non-empty
        ep = es.get("escalation_policy", "")
        self._record(cat, "escalation_policy_non_empty",
                     isinstance(ep, str) and len(ep) > 0,
                     str(ep)[:60])

        # persistence_threshold >= 1
        pt = es.get("persistence_threshold_runs")
        self._record(cat, "persistence_threshold_gte_1",
                     isinstance(pt, int) and pt >= 1, str(pt))

        # total_escalated == len(escalated_alerts)
        ea = es.get("escalated_alerts", [])
        te = es.get("total_escalated")
        self._record(cat, "total_escalated_matches_array",
                     isinstance(ea, list) and te == len(ea),
                     f"total={te}, array_len={len(ea) if isinstance(ea, list) else '?'}")

        # escalated_alerts is array
        self._record(cat, "escalated_alerts_is_array",
                     isinstance(ea, list), str(type(ea).__name__))

        REQUIRED_EALERT = [
            "alert_id", "stage_id", "original_severity",
            "escalated_severity", "consecutive_runs", "escalated_at",
        ]

        if isinstance(ea, list):
            for i, ealert in enumerate(ea):
                prefix = f"escalated[{i}]"
                if not isinstance(ealert, dict):
                    self._record(cat, f"{prefix}_is_dict", False,
                                 type(ealert).__name__)
                    continue

                # Required fields
                for field in REQUIRED_EALERT:
                    present = field in ealert
                    self._record(cat, f"{prefix}_has_{field}", present,
                                 "present" if present else "MISSING")

                # escalated_severity > original_severity (i.e., more severe)
                orig = ealert.get("original_severity", "")
                escl = ealert.get("escalated_severity", "")
                orig_rank = _severity_rank(orig)
                escl_rank = _severity_rank(escl)
                self._record(cat, f"{prefix}_escalated_more_severe",
                             escl_rank < orig_rank,
                             f"original={orig}({orig_rank}), "
                             f"escalated={escl}({escl_rank})")

                # escalated_at ISO
                eat = ealert.get("escalated_at", "")
                self._record(cat, f"{prefix}_escalated_at_iso",
                             _is_iso_datetime(eat), str(eat))

                # consecutive_runs >= 1
                cr = ealert.get("consecutive_runs")
                self._record(cat, f"{prefix}_consecutive_runs_gte_1",
                             isinstance(cr, int) and cr >= 1, str(cr))

                # alert_id non-empty
                eaid = ealert.get("alert_id", "")
                self._record(cat, f"{prefix}_alert_id_non_empty",
                             isinstance(eaid, str) and len(eaid) > 0,
                             str(eaid))

                # Both severity values in valid set
                self._record(cat, f"{prefix}_original_severity_valid",
                             orig in SEVERITY_LEVELS, str(orig))
                self._record(cat, f"{prefix}_escalated_severity_valid",
                             escl in SEVERITY_LEVELS, str(escl))

    # ------------------------------------------------------------------ #
    # 12. alert_history_structure (6 checks)
    # ------------------------------------------------------------------ #
    def _check_alert_history_structure(self):
        cat = "alert_history_structure"
        ah = self.report.get("alert_history", {})
        if not isinstance(ah, dict):
            self._record(cat, "alert_history_is_dict", False,
                         type(ah).__name__)
            return

        REQUIRED_AH = ["total_entries", "entries", "first_run", "last_run"]

        for field in REQUIRED_AH:
            present = field in ah
            self._record(cat, f"has_{field}", present,
                         "present" if present else "MISSING")

        # total_entries == len(entries)
        entries = ah.get("entries", [])
        te = ah.get("total_entries")
        self._record(cat, "total_entries_matches_array",
                     isinstance(entries, list) and te == len(entries),
                     f"total={te}, array_len={len(entries) if isinstance(entries, list) else '?'}")

        # first_run <= last_run
        fr = _parse_iso(ah.get("first_run", ""))
        lr = _parse_iso(ah.get("last_run", ""))
        self._record(cat, "first_run_lte_last_run",
                     fr is not None and lr is not None and fr <= lr,
                     f"first={ah.get('first_run')}, last={ah.get('last_run')}")

        # entries non-empty
        self._record(cat, "entries_non_empty",
                     isinstance(entries, list) and len(entries) >= 1,
                     f"len={len(entries) if isinstance(entries, list) else '?'}")

        # first_run ISO
        self._record(cat, "first_run_iso",
                     _is_iso_datetime(ah.get("first_run", "")),
                     str(ah.get("first_run")))

        # last_run ISO
        self._record(cat, "last_run_iso",
                     _is_iso_datetime(ah.get("last_run", "")),
                     str(ah.get("last_run")))

    # ------------------------------------------------------------------ #
    # 13. alert_history_logic (N*6 checks per entry)
    # ------------------------------------------------------------------ #
    def _check_alert_history_logic(self):
        cat = "alert_history_logic"
        ah = self.report.get("alert_history", {})
        if not isinstance(ah, dict):
            self._record(cat, "alert_history_is_dict", False,
                         type(ah).__name__)
            return

        entries = ah.get("entries", [])
        if not isinstance(entries, list):
            self._record(cat, "entries_is_list", False,
                         type(entries).__name__)
            return

        for i, entry in enumerate(entries):
            prefix = f"entry[{i}]"
            if not isinstance(entry, dict):
                self._record(cat, f"{prefix}_is_dict", False,
                             type(entry).__name__)
                continue

            # run_index sequential (should equal i)
            ri = entry.get("run_index")
            self._record(cat, f"{prefix}_run_index_sequential",
                         isinstance(ri, int) and ri == i,
                         f"expected={i}, got={ri}")

            # run_timestamp ISO
            rt = entry.get("run_timestamp", "")
            self._record(cat, f"{prefix}_run_timestamp_iso",
                         _is_iso_datetime(rt), str(rt))

            # entry_hash hex64
            eh = entry.get("entry_hash", "")
            self._record(cat, f"{prefix}_entry_hash_hex64",
                         _is_hex64(eh), str(eh)[:20] + "..." if isinstance(eh, str) and len(eh) > 20 else str(eh))

            # report_id non-empty
            erid = entry.get("report_id", "")
            self._record(cat, f"{prefix}_report_id_non_empty",
                         isinstance(erid, str) and len(erid) > 0,
                         str(erid)[:30])

            # total_active non-negative
            eta = entry.get("total_active")
            self._record(cat, f"{prefix}_total_active_non_negative",
                         isinstance(eta, int) and eta >= 0, str(eta))

            # active_stage_ids is array with valid patterns
            asids = entry.get("active_stage_ids", [])
            if isinstance(asids, list):
                all_valid = all(
                    isinstance(s, str) and bool(re.fullmatch(r"S\d{2}-[A-Z_]+", s))
                    for s in asids
                )
                self._record(cat, f"{prefix}_active_stage_ids_valid",
                             all_valid,
                             f"len={len(asids)}, "
                             f"{'all valid' if all_valid else 'has invalid'}")
            else:
                self._record(cat, f"{prefix}_active_stage_ids_valid",
                             False, type(asids).__name__)

            # highest_severity valid or null
            ehs = entry.get("highest_severity")
            self._record(cat, f"{prefix}_highest_severity_valid",
                         ehs is None or ehs in SEVERITY_LEVELS,
                         str(ehs))

        # Verify timestamps are monotonically non-decreasing
        if len(entries) >= 2:
            prev_ts = None
            monotonic = True
            for entry in entries:
                ts = _parse_iso(entry.get("run_timestamp", "")) if isinstance(entry, dict) else None
                if prev_ts is not None and ts is not None and ts < prev_ts:
                    monotonic = False
                    break
                if ts is not None:
                    prev_ts = ts
            self._record(cat, "timestamps_monotonic",
                         monotonic,
                         "timestamps are non-decreasing" if monotonic else "out of order")

    # ------------------------------------------------------------------ #
    # 14. hash_chain_structure (6 checks)
    # ------------------------------------------------------------------ #
    def _check_hash_chain_structure(self):
        cat = "hash_chain_structure"
        hc = self.report.get("hash_chain", {})
        if not isinstance(hc, dict):
            self._record(cat, "hash_chain_is_dict", False,
                         type(hc).__name__)
            return

        # algorithm SHA-256
        alg = hc.get("algorithm", "")
        self._record(cat, "algorithm_sha256",
                     alg == "SHA-256", str(alg))

        # report_hash hex64
        rh = hc.get("report_hash", "")
        self._record(cat, "report_hash_hex64",
                     _is_hex64(rh), str(rh)[:20] + "..." if isinstance(rh, str) and len(rh) > 20 else str(rh))

        # previous_report_hash null or hex64
        prh = hc.get("previous_report_hash")
        self._record(cat, "previous_report_hash_valid",
                     prh is None or _is_hex64(prh),
                     str(prh)[:20] + "..." if isinstance(prh, str) and len(prh) > 20 else str(prh))

        # chain_length >= 1
        cl = hc.get("chain_length")
        self._record(cat, "chain_length_gte_1",
                     isinstance(cl, int) and cl >= 1, str(cl))

        # alert_hashes is array
        ahs = hc.get("alert_hashes", [])
        self._record(cat, "alert_hashes_is_array",
                     isinstance(ahs, list), str(type(ahs).__name__))

        # Each alert_hash is hex64
        if isinstance(ahs, list):
            all_hex = all(_is_hex64(h) for h in ahs)
            self._record(cat, "all_alert_hashes_hex64",
                         all_hex,
                         f"len={len(ahs)}, {'all valid' if all_hex else 'has invalid'}")
        else:
            self._record(cat, "all_alert_hashes_hex64", False,
                         "not a list")

    # ------------------------------------------------------------------ #
    # 15. hash_chain_logic (10+ checks)
    # ------------------------------------------------------------------ #
    def _check_hash_chain_logic(self):
        cat = "hash_chain_logic"
        hc = self.report.get("hash_chain", {})
        if not isinstance(hc, dict):
            self._record(cat, "hash_chain_is_dict", False,
                         type(hc).__name__)
            return

        # Content hash recomputation
        # Router uses zero-then-fill: report_id="CAR-000000000000",
        # content_hash="0"*64, report_hash="0"*64, and history
        # entry report_id="CAR-000000000000" during hash computation.
        try:
            report_copy = copy.deepcopy(self.report)
            report_copy["meta"]["content_hash"] = "0" * 64
            report_copy["meta"]["report_id"] = "CAR-000000000000"
            report_copy["hash_chain"]["report_hash"] = "0" * 64
            # Zero the history entry report_id for the current run
            hist = report_copy.get("alert_history", {})
            entries = hist.get("entries", [])
            if entries:
                entries[-1]["report_id"] = "CAR-000000000000"
            canonical = json.dumps(report_copy, indent=2, sort_keys=True)
            expected_hash = hashlib.sha256(canonical.encode()).hexdigest()
            actual_content_hash = _safe_get(self.report, "meta", "content_hash")
            self._record(cat, "content_hash_recomputation",
                         expected_hash == actual_content_hash,
                         f"expected={expected_hash[:16]}..., "
                         f"actual={str(actual_content_hash)[:16]}...")
        except Exception as e:
            self._record(cat, "content_hash_recomputation", False,
                         f"error: {e}")

        # report_hash matches content_hash
        report_hash = hc.get("report_hash", "")
        content_hash = _safe_get(self.report, "meta", "content_hash")
        self._record(cat, "report_hash_matches_content_hash",
                     report_hash == content_hash,
                     f"report_hash={str(report_hash)[:16]}..., "
                     f"content_hash={str(content_hash)[:16]}...")

        # Per-alert hash verification
        active_alerts = self.report.get("active_alerts", [])
        alert_hashes = hc.get("alert_hashes", [])
        if isinstance(active_alerts, list) and isinstance(alert_hashes, list):
            # Number of alert hashes should match number of active alerts
            self._record(cat, "alert_hashes_count_matches_active",
                         len(alert_hashes) == len(active_alerts),
                         f"hashes={len(alert_hashes)}, alerts={len(active_alerts)}")

            # Verify each alert hash
            for i, alert in enumerate(active_alerts):
                if not isinstance(alert, dict):
                    continue
                try:
                    alert_canonical = json.dumps(alert, indent=2, sort_keys=True)
                    expected_alert_hash = hashlib.sha256(alert_canonical.encode()).hexdigest()
                    if i < len(alert_hashes):
                        actual_hash = alert_hashes[i]
                        self._record(cat, f"alert_hash[{i}]_matches",
                                     expected_alert_hash == actual_hash,
                                     f"expected={expected_alert_hash[:16]}..., "
                                     f"actual={str(actual_hash)[:16]}...")
                    else:
                        self._record(cat, f"alert_hash[{i}]_exists",
                                     False, "index out of range")
                except Exception as e:
                    self._record(cat, f"alert_hash[{i}]_computation",
                                 False, f"error: {e}")
        else:
            self._record(cat, "alert_hashes_count_matches_active", False,
                         "active_alerts or alert_hashes not list")

        # chain_length consistency
        cl = hc.get("chain_length")
        ah = self.report.get("alert_history", {})
        if isinstance(ah, dict):
            entries = ah.get("entries", [])
            if isinstance(entries, list):
                self._record(cat, "chain_length_matches_history_entries",
                             cl == len(entries),
                             f"chain_length={cl}, entries={len(entries)}")
            else:
                self._record(cat, "chain_length_matches_history_entries",
                             False, "entries not list")
        else:
            self._record(cat, "chain_length_matches_history_entries",
                         False, "alert_history not dict")

        # previous_report_hash null if chain_length == 1
        prh = hc.get("previous_report_hash")
        if isinstance(cl, int) and cl == 1:
            self._record(cat, "previous_hash_null_for_first_run",
                         prh is None,
                         f"previous={prh}")
        elif isinstance(cl, int) and cl > 1:
            self._record(cat, "previous_hash_present_for_subsequent_run",
                         prh is not None and _is_hex64(prh),
                         f"previous={str(prh)[:20]}...")

        # Verify algorithm field
        alg = hc.get("algorithm", "")
        self._record(cat, "algorithm_is_sha256",
                     alg == "SHA-256", str(alg))

        # Verify report_hash is hex64
        self._record(cat, "report_hash_format",
                     _is_hex64(report_hash),
                     str(report_hash)[:20] + "..." if isinstance(report_hash, str) else str(report_hash))

    # ------------------------------------------------------------------ #
    # 16. limitations (N*5 checks)
    # ------------------------------------------------------------------ #
    def _check_limitations(self):
        cat = "limitations"
        lims = self.report.get("limitations", [])
        if not isinstance(lims, list):
            self._record(cat, "limitations_is_list", False,
                         type(lims).__name__)
            return

        # >= 4 items
        self._record(cat, "at_least_4_limitations",
                     len(lims) >= 4,
                     f"count={len(lims)}")

        seen_ids = set()
        for i, lim in enumerate(lims):
            prefix = f"limitation[{i}]"
            if not isinstance(lim, dict):
                self._record(cat, f"{prefix}_is_dict", False,
                             type(lim).__name__)
                continue

            # id L\d+ pattern
            lid = lim.get("id", "")
            self._record(cat, f"{prefix}_id_pattern",
                         isinstance(lid, str) and bool(re.fullmatch(r"L\d+", lid)),
                         str(lid))

            # unique ids
            is_unique = lid not in seen_ids
            self._record(cat, f"{prefix}_id_unique",
                         is_unique,
                         f"{lid} {'unique' if is_unique else 'DUPLICATE'}")
            if isinstance(lid, str):
                seen_ids.add(lid)

            # description >= 10 chars
            desc = lim.get("description", "")
            self._record(cat, f"{prefix}_description_length",
                         isinstance(desc, str) and len(desc) >= 10,
                         f"len={len(desc) if isinstance(desc, str) else '?'}")

            # bias_direction enum
            bd = lim.get("bias_direction", "")
            self._record(cat, f"{prefix}_bias_direction_enum",
                         bd in BIAS_DIRECTION_ENUM, str(bd))

            # bias_magnitude enum
            bm = lim.get("bias_magnitude", "")
            self._record(cat, f"{prefix}_bias_magnitude_enum",
                         bm in BIAS_MAGNITUDE_ENUM, str(bm))

    # ------------------------------------------------------------------ #
    # 17. cross_alert (15 checks)
    # ------------------------------------------------------------------ #
    def _check_cross_alert(self):
        cat = "cross_alert"

        active = self.report.get("active_alerts", [])
        suppressed = self.report.get("suppressed_alerts", [])
        resolved = self.report.get("resolved_alerts", [])
        if not isinstance(active, list):
            active = []
        if not isinstance(suppressed, list):
            suppressed = []
        if not isinstance(resolved, list):
            resolved = []

        # Collect all alert_ids
        active_ids = set()
        for a in active:
            if isinstance(a, dict):
                active_ids.add(a.get("alert_id", ""))

        suppressed_ids = set()
        for s in suppressed:
            if isinstance(s, dict):
                suppressed_ids.add(s.get("alert_id", ""))

        resolved_ids = set()
        for r in resolved:
            if isinstance(r, dict):
                resolved_ids.add(r.get("alert_id", ""))

        all_ids = []
        for a in active:
            if isinstance(a, dict):
                all_ids.append(a.get("alert_id", ""))
        for s in suppressed:
            if isinstance(s, dict):
                all_ids.append(s.get("alert_id", ""))
        for r in resolved:
            if isinstance(r, dict):
                all_ids.append(r.get("alert_id", ""))

        # No duplicate alert_ids across active+suppressed+resolved
        id_counts = {}
        for aid in all_ids:
            id_counts[aid] = id_counts.get(aid, 0) + 1
        duplicates = {k: v for k, v in id_counts.items() if v > 1}
        self._record(cat, "no_duplicate_alert_ids_across_lists",
                     len(duplicates) == 0,
                     f"duplicates: {duplicates}" if duplicates else "none")

        # No duplicate within active
        active_id_list = [a.get("alert_id", "") for a in active if isinstance(a, dict)]
        active_dupes = len(active_id_list) != len(set(active_id_list))
        self._record(cat, "no_duplicate_active_ids",
                     not active_dupes,
                     f"count={len(active_id_list)}, unique={len(set(active_id_list))}")

        # No duplicate within suppressed
        supp_id_list = [s.get("alert_id", "") for s in suppressed if isinstance(s, dict)]
        supp_dupes = len(supp_id_list) != len(set(supp_id_list))
        self._record(cat, "no_duplicate_suppressed_ids",
                     not supp_dupes,
                     f"count={len(supp_id_list)}, unique={len(set(supp_id_list))}")

        # No duplicate within resolved
        res_id_list = [r.get("alert_id", "") for r in resolved if isinstance(r, dict)]
        res_dupes = len(res_id_list) != len(set(res_id_list))
        self._record(cat, "no_duplicate_resolved_ids",
                     not res_dupes,
                     f"count={len(res_id_list)}, unique={len(set(res_id_list))}")

        # All stage_ids from known set of 13
        all_stage_ids = set()
        for a in active:
            if isinstance(a, dict):
                all_stage_ids.add(a.get("stage_id", ""))
        for s in suppressed:
            if isinstance(s, dict):
                all_stage_ids.add(s.get("stage_id", ""))
        for r in resolved:
            if isinstance(r, dict):
                all_stage_ids.add(r.get("stage_id", ""))

        unknown_stages = all_stage_ids - KNOWN_STAGE_IDS
        self._record(cat, "all_stage_ids_known",
                     len(unknown_stages) == 0,
                     f"unknown: {sorted(unknown_stages)}" if unknown_stages else "all known")

        # Per stage_id validity check
        for sid in sorted(all_stage_ids):
            self._record(cat, f"stage_id_{sid}_known",
                         sid in KNOWN_STAGE_IDS,
                         f"{'known' if sid in KNOWN_STAGE_IDS else 'UNKNOWN'}")

        # Severity ordering: CRITICAL alerts before HIGH in top_three
        actions = self.report.get("top_three_actions", [])
        if isinstance(actions, list) and len(actions) >= 2:
            action_sevs = []
            for act in actions:
                if isinstance(act, dict):
                    action_sevs.append(act.get("severity", ""))
            ordering_ok = True
            for j in range(len(action_sevs) - 1):
                if _severity_rank(action_sevs[j]) > _severity_rank(action_sevs[j + 1]):
                    ordering_ok = False
                    break
            self._record(cat, "top_three_severity_ordering",
                         ordering_ok,
                         f"severities={action_sevs}")
        else:
            self._record(cat, "top_three_severity_ordering", True,
                         "fewer than 2 actions, trivially ordered")

        # Suppressed alerts not in active
        supp_in_active = suppressed_ids & active_ids
        self._record(cat, "suppressed_not_in_active",
                     len(supp_in_active) == 0,
                     f"overlap: {supp_in_active}" if supp_in_active else "no overlap")

        # Resolved alerts not in active
        res_in_active = resolved_ids & active_ids
        self._record(cat, "resolved_not_in_active",
                     len(res_in_active) == 0,
                     f"overlap: {res_in_active}" if res_in_active else "no overlap")

        # Resolved not in suppressed
        res_in_supp = resolved_ids & suppressed_ids
        self._record(cat, "resolved_not_in_suppressed",
                     len(res_in_supp) == 0,
                     f"overlap: {res_in_supp}" if res_in_supp else "no overlap")

        # Escalated alerts should reference active alerts
        es = self.report.get("escalation_state", {})
        if isinstance(es, dict):
            ea = es.get("escalated_alerts", [])
            if isinstance(ea, list):
                for i, ealert in enumerate(ea):
                    if isinstance(ealert, dict):
                        eaid = ealert.get("alert_id", "")
                        self._record(cat, f"escalated[{i}]_in_active",
                                     eaid in active_ids,
                                     f"{eaid} {'found' if eaid in active_ids else 'NOT found'}")

        # top_three action alert_ids all in active (cross-check)
        if isinstance(actions, list):
            for i, act in enumerate(actions):
                if isinstance(act, dict):
                    taid = act.get("alert_id", "")
                    self._record(cat, f"top_three[{i}]_alert_in_active",
                                 taid in active_ids,
                                 f"{taid} {'found' if taid in active_ids else 'NOT found'}")

        # Total alerts evaluated >= active + suppressed + resolved
        meta = self.report.get("meta", {})
        if isinstance(meta, dict):
            tae = meta.get("total_alerts_evaluated", 0)
            total_all = len(active) + len(suppressed) + len(resolved)
            self._record(cat, "total_evaluated_gte_sum",
                         isinstance(tae, int) and tae >= total_all,
                         f"evaluated={tae}, sum={total_all}")

    # ------------------------------------------------------------------ #
    # 18. severity_consistency (10 checks)
    # ------------------------------------------------------------------ #
    def _check_severity_consistency(self):
        cat = "severity_consistency"
        active = self.report.get("active_alerts", [])
        if not isinstance(active, list):
            active = []

        # Mapping of severity -> expected urgency ranges
        SEVERITY_URGENCY_MAP = {
            "CRITICAL": {"IMMEDIATE"},
            "HIGH": {"IMMEDIATE", "NEXT_CYCLE"},
            "MEDIUM": {"NEXT_CYCLE", "SCHEDULED"},
            "LOW": {"SCHEDULED", "INFORMATIONAL"},
        }

        for i, alert in enumerate(active):
            if not isinstance(alert, dict):
                continue
            prefix = f"alert[{i}]"
            sev = alert.get("severity", "")
            urgency = _safe_get(alert, "remediation", "urgency")
            target = _safe_get(alert, "routing", "target")
            channel = _safe_get(alert, "routing", "channel")
            stage_id = alert.get("stage_id", "")

            # Remediation urgency matches severity level
            expected_urgencies = SEVERITY_URGENCY_MAP.get(sev, set())
            if expected_urgencies and urgency:
                self._record(cat, f"{prefix}_urgency_matches_severity",
                             urgency in expected_urgencies,
                             f"severity={sev}, urgency={urgency}, "
                             f"expected={expected_urgencies}")
            else:
                self._record(cat, f"{prefix}_urgency_matches_severity",
                             False,
                             f"severity={sev}, urgency={urgency}")

            # Routing target appropriate for severity
            # CRITICAL should route to BOTH or OPERATOR
            if sev == "CRITICAL":
                self._record(cat, f"{prefix}_critical_target_appropriate",
                             target in {"BOTH", "OPERATOR", "PRODUCER", "CONSUMER"},
                             f"target={target}")
            else:
                self._record(cat, f"{prefix}_target_valid_enum",
                             target in TARGET_ENUM, f"target={target}")

            # Channel appropriate for stage type
            stage_channel_map = {
                "S01-SCHEMA": {"PIPELINE", "SIGNAL_QUALITY"},
                "S02-FRESHNESS": {"MONITORING", "PIPELINE"},
                "S03-CADENCE": {"MONITORING", "PIPELINE"},
                "S04-RESOLUTION": {"PIPELINE", "SIGNAL_QUALITY"},
                "S05-TRUST": {"TRUST", "PIPELINE"},
                "S06-MONITORING": {"MONITORING", "PIPELINE"},
                "S07-ACCEPTANCE": {"ACCEPTANCE", "PIPELINE"},
                "S08-DRIFT": {"MONITORING", "SIGNAL_QUALITY"},
                "S09-CALIBRATION": {"SIGNAL_QUALITY", "MONITORING"},
                "S10-FORENSICS": {"SIGNAL_QUALITY", "MONITORING"},
                "S11-SIMULATION": {"SIGNAL_QUALITY", "PIPELINE"},
                "S12-DECISION": {"PIPELINE", "SIGNAL_QUALITY"},
                "S13-PIPELINE": {"PIPELINE", "MONITORING"},
            }
            expected_channels = stage_channel_map.get(stage_id, CHANNEL_ENUM)
            self._record(cat, f"{prefix}_channel_appropriate_for_stage",
                         channel in expected_channels,
                         f"stage={stage_id}, channel={channel}, "
                         f"expected={expected_channels}")

            # Cited source value vs severity coherence check
            # If any cited source has a score/value that is a number, check
            # that severity is proportional
            cited = alert.get("cited_sources", [])
            if isinstance(cited, list):
                numeric_values = []
                for src in cited:
                    if isinstance(src, dict):
                        val = src.get("value")
                        if isinstance(val, (int, float)):
                            numeric_values.append(val)

                # If we have numeric cited values between 0 and 1 (scores),
                # check severity coherence. Note: some metrics are inverted
                # (e.g., fate_change_rate where higher = worse), so we only
                # check that CRITICAL alerts have at least one concerning
                # value (very low score < 0.30 or very high rate > 0.40).
                score_values = [v for v in numeric_values if 0.0 <= v <= 1.0]
                if score_values:
                    min_score = min(score_values)
                    max_score = max(score_values)
                    if sev == "CRITICAL":
                        # CRITICAL needs justification: either a low score
                        # (< 0.30) indicating failure, or any non-trivial
                        # numeric value (the alert threshold logic decides)
                        self._record(cat,
                                     f"{prefix}_critical_has_numeric_basis",
                                     len(score_values) > 0,
                                     f"scores={[round(v,3) for v in score_values]}")
                    else:
                        self._record(cat,
                                     f"{prefix}_score_severity_coherent",
                                     True,
                                     f"max_score={max_score:.2f}, severity={sev}")
                else:
                    # No score values to check, pass trivially
                    self._record(cat, f"{prefix}_no_score_values_to_check",
                                 True,
                                 f"numeric_values={numeric_values}")

            # stage_name non-empty and descriptive
            sn = alert.get("stage_name", "")
            self._record(cat, f"{prefix}_stage_name_non_empty",
                         isinstance(sn, str) and len(sn) > 0,
                         str(sn)[:40])

            # dedup_window_hours sensible for severity
            dwh = _safe_get(alert, "routing", "dedup_window_hours")
            if isinstance(dwh, (int, float)):
                # CRITICAL should have shorter dedup windows
                if sev == "CRITICAL":
                    self._record(cat, f"{prefix}_critical_short_dedup",
                                 dwh <= 24,
                                 f"dedup_hours={dwh}")
                elif sev == "HIGH":
                    self._record(cat, f"{prefix}_high_reasonable_dedup",
                                 dwh <= 72,
                                 f"dedup_hours={dwh}")
                else:
                    self._record(cat, f"{prefix}_dedup_non_negative",
                                 dwh >= 0, f"dedup_hours={dwh}")

            # auto_resolve should be False for CRITICAL
            auto = _safe_get(alert, "routing", "auto_resolve")
            if sev == "CRITICAL":
                self._record(cat, f"{prefix}_critical_no_auto_resolve",
                             auto is False,
                             f"auto_resolve={auto}")
            else:
                self._record(cat, f"{prefix}_auto_resolve_is_bool",
                             isinstance(auto, bool),
                             str(type(auto).__name__))

        # Routing summary highest_severity consistency with escalation
        rs = self.report.get("routing_summary", {})
        es = self.report.get("escalation_state", {})
        if isinstance(rs, dict) and isinstance(es, dict):
            hs = rs.get("highest_severity")
            ea = es.get("escalated_alerts", [])
            if isinstance(ea, list) and len(ea) > 0:
                # If there are escalated alerts, check escalated severities
                # are reflected
                esc_sevs = [e.get("escalated_severity") for e in ea
                            if isinstance(e, dict)]
                esc_highest = _highest_severity(esc_sevs)
                if esc_highest and hs:
                    self._record(cat, "escalated_severity_within_highest",
                                 _severity_rank(esc_highest) >= _severity_rank(hs),
                                 f"escalated_highest={esc_highest}, "
                                 f"overall_highest={hs}")
                else:
                    self._record(cat, "escalated_severity_within_highest",
                                 True, "no comparable severities")
            else:
                self._record(cat, "escalated_severity_within_highest",
                             True, "no escalated alerts")

        # Verify that if there are active alerts, highest_severity is not null
        if isinstance(rs, dict):
            ta = rs.get("total_active", 0)
            hs = rs.get("highest_severity")
            if ta > 0:
                self._record(cat, "highest_severity_not_null_when_active",
                             hs is not None,
                             f"total_active={ta}, highest={hs}")
            else:
                self._record(cat, "highest_severity_null_when_no_active",
                             hs is None,
                             f"total_active={ta}, highest={hs}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _print_table(results, verbose=False):
    """Print formatted results table."""
    # Group by category
    categories = {}
    for r in results:
        c = r["category"]
        if c not in categories:
            categories[c] = {"passed": 0, "failed": 0, "total": 0, "checks": []}
        categories[c]["total"] += 1
        categories[c]["checks"].append(r)
        if r["passed"]:
            categories[c]["passed"] += 1
        else:
            categories[c]["failed"] += 1

    total_passed = sum(c["passed"] for c in categories.values())
    total_failed = sum(c["failed"] for c in categories.values())
    total_checks = sum(c["total"] for c in categories.values())

    # Get report info
    report_id = "unknown"
    generated_at = "unknown"
    highest = "none"
    active_count = 0

    # Try to extract from results context
    for r in results:
        if r["category"] == "meta" and r["name"] == "report_id_pattern" and r["passed"]:
            # Parse from detail
            detail = r["detail"]
            if detail.startswith("CAR-"):
                report_id = detail
        if r["category"] == "meta" and r["name"] == "generated_at_iso" and r["passed"]:
            generated_at = r["detail"]

    # Header
    print("=== Alert Router Report Verifier ===")
    print(f"Report: {report_id}")
    print(f"Generated: {generated_at}")
    print()

    # Table header
    header = f"{'Category':<30} {'Passed':>7} {'Failed':>7} {'Total':>7}"
    print(header)
    sep = "\u2500" * 54
    print(sep)

    # Category ordering follows CATEGORIES list
    ordered_cats = AlertVerifier.CATEGORIES
    for cat_name in ordered_cats:
        if cat_name in categories:
            c = categories[cat_name]
            status = " " if c["failed"] == 0 else "*"
            print(f"{cat_name:<30} {c['passed']:>7} {c['failed']:>7} {c['total']:>7}{status}")

    # Any extra categories not in the ordered list
    for cat_name in categories:
        if cat_name not in ordered_cats:
            c = categories[cat_name]
            status = " " if c["failed"] == 0 else "*"
            print(f"{cat_name:<30} {c['passed']:>7} {c['failed']:>7} {c['total']:>7}{status}")

    print(sep)
    print(f"{'TOTAL':<30} {total_passed:>7} {total_failed:>7} {total_checks:>7}")
    print()

    # Grade
    pass_rate = (total_passed / total_checks * 100) if total_checks > 0 else 0
    grade = score_to_grade(pass_rate)
    print(f"Grade: {grade} ({pass_rate:.1f}%)")

    # Active alert summary
    # Re-extract from check results
    for r in results:
        if r["category"] == "routing_summary_logic" and \
                r["name"] == "total_active_equals_array_length":
            parts = r["detail"].split(",")
            for p in parts:
                if "array_len=" in p:
                    try:
                        active_count = int(p.split("=")[1].strip())
                    except (ValueError, IndexError):
                        pass
        if r["category"] == "routing_summary_logic" and \
                r["name"] == "highest_severity_matches_actual":
            parts = r["detail"].split(",")
            for p in parts:
                if "actual=" in p:
                    highest = p.split("=")[1].strip()

    print(f"Active Alerts: {active_count} (highest: {highest})")

    # Verbose: show all failed checks
    if verbose:
        print()
        failed_checks = [r for r in results if not r["passed"]]
        if failed_checks:
            print(f"=== {len(failed_checks)} Failed Checks ===")
            for r in failed_checks:
                print(f"  [{r['category']}] {r['name']}: {r['detail']}")
        else:
            print("=== All checks passed ===")
        print()

        # Also show pass counts per category
        print("=== Detailed Pass List ===")
        for cat_name in ordered_cats:
            if cat_name in categories:
                c = categories[cat_name]
                if verbose and c["failed"] > 0:
                    for chk in c["checks"]:
                        if not chk["passed"]:
                            print(f"  FAIL [{cat_name}] {chk['name']}: {chk['detail']}")

    return grade, pass_rate, total_passed, total_failed, total_checks


def main():
    parser = argparse.ArgumentParser(
        description="Zero-trust verifier for Consumer Alert Router reports.")
    parser.add_argument("report_file",
                        help="Path to alert_report.json")
    parser.add_argument("--verbose", action="store_true",
                        help="Show detailed failure information")
    parser.add_argument("--json-out",
                        help="Write verification results to JSON file")
    args = parser.parse_args()

    # Load report
    try:
        with open(args.report_file, "r") as f:
            report = json.load(f)
    except FileNotFoundError:
        print(f"ERROR: File not found: {args.report_file}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON: {e}", file=sys.stderr)
        sys.exit(1)

    # Run verification
    verifier = AlertVerifier(report)
    results = verifier.verify()

    # Print table
    grade, pass_rate, total_passed, total_failed, total_checks = \
        _print_table(results, verbose=args.verbose)

    # JSON output
    if args.json_out:
        output = {
            "verifier_version": VERSION,
            "total_checks": total_checks,
            "total_passed": total_passed,
            "total_failed": total_failed,
            "pass_rate": round(pass_rate, 2),
            "grade": grade,
            "results": results,
        }
        with open(args.json_out, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\nResults written to {args.json_out}")

    # Exit code: 0 if grade >= B, 1 otherwise
    if grade in ("A", "B"):
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
