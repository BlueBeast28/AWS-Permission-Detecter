"""Analysis pipeline: run detectors, score, explain and package findings.

Inputs are saved snapshots only, so everything here works offline.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from common.errors import ValidationError
from config import SCHEMA_VERSION, RiskThresholds
from detection import config_changes
from detection.action_expansion import detect_action_expansion
from detection.permissions import is_privileged_role, role_policy_gaps
from detection.posture import analyze_role_posture
from detection.resource_expansion import detect_resource_expansion
from detection.trust_drift import detect_trust_drift
from explanations.finding_explainer import explain_finding
from risk.scorer import SEVERITIES, score_finding


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _digest(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def comparison_report_id(baseline_id: str, current_id: str) -> str:
    return f"rpt-cmp-{_digest(baseline_id, current_id)}"


def analysis_report_id(snapshot_id: str) -> str:
    return f"rpt-ana-{_digest(snapshot_id)}"


def finalize_finding(draft: dict, context: dict) -> dict:
    risk = score_finding(
        draft["factors"],
        draft["confidence"],
        draft.get("uncertainty"),
        context["thresholds"],
        evidence=draft.get("evidence"),
    )
    finding = {
        "schema_version": SCHEMA_VERSION,
        "finding_id": "fnd-" + _digest(context["report_id"], draft["finding_type"], draft["role_name"], draft["key"]),
        "report_id": context["report_id"],
        "finding_type": draft["finding_type"],
        "category": context["category"],
        "classification": draft["classification"],
        "analysis_method": draft["analysis_method"],
        "uncertain": bool(risk["uncertainty"]) or risk["confidence"] != "high",
        "title": "",
        "role_name": draft["role_name"],
        "role_arn": draft.get("role_arn"),
        "account_id": context["account_id"],
        "source": context["source"],
        "baseline_snapshot_id": context["baseline_snapshot_id"],
        "current_snapshot_id": context["current_snapshot_id"],
        "detected_at": context["detected_at"],
        "previous_state": draft.get("previous_state"),
        "current_state": draft.get("current_state"),
        "evidence": draft.get("evidence") or {},
        "severity": risk["severity"],
        "risk_score": risk["score"],
        "risk": risk,
    }
    explanation = explain_finding(finding)
    finding["title"] = explanation["title"]
    finding["explanation"] = explanation
    finding["remediation"] = explanation["remediation"]
    return finding


def build_summary(findings: list[dict]) -> dict:
    by_severity = {s: 0 for s in SEVERITIES}
    by_type: dict[str, int] = {}
    for f in findings:
        by_severity[f["severity"]] += 1
        by_type[f["finding_type"]] = by_type.get(f["finding_type"], 0) + 1
    return {
        "total": len(findings),
        "by_severity": by_severity,
        "by_type": dict(sorted(by_type.items())),
        "roles_affected": len({f["role_name"] for f in findings}),
        "max_score": max((f["risk_score"] for f in findings), default=0),
        "uncertain": sum(1 for f in findings if f["uncertain"]),
    }


def _sort(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (-f["risk_score"], f["role_name"], f["finding_type"], f["finding_id"]))


def _role_drafts(base: dict, cur: dict, baseline: dict, current: dict) -> list[dict]:
    account_id = current.get("account_id")
    base_gaps = role_policy_gaps(base, baseline.get("collection_errors"))
    cur_gaps = role_policy_gaps(cur, current.get("collection_errors"))
    trust_gap = base.get("trust_policy_status") != "ok" or cur.get("trust_policy_status") != "ok"
    drafts = []
    drafts += config_changes.managed_policy_changes(base, cur)
    drafts += config_changes.inline_policy_changes(base, cur)
    drafts += config_changes.boundary_changes(base, cur)
    drafts += config_changes.session_duration_change(base, cur)
    drafts += config_changes.metadata_changes(base, cur)
    drafts += detect_action_expansion(base, cur, base_gaps, cur_gaps)
    drafts += detect_resource_expansion(base, cur, base_gaps, cur_gaps)
    drafts += detect_trust_drift(base, cur, account_id)
    drafts += config_changes.analysis_gap(cur, base_gaps, cur_gaps, trust_gap)
    if is_privileged_role(cur):
        # Who can reach a powerful role matters more than who can reach a narrow one.
        for draft in drafts:
            if draft["classification"] in ("potential_trust_exposure", "restrictive_control_removed") and draft[
                "finding_type"
            ] in ("trust_policy_change", "permissions_boundary_change"):
                draft["factors"].append(
                    {"id": "privileged_role_context", "detail": "The role has administrative or privilege-escalation permissions."}
                )
    return drafts


def compare_snapshots(baseline: dict, current: dict, thresholds: RiskThresholds, detected_at: str | None = None) -> dict:
    if baseline["snapshot_id"] == current["snapshot_id"]:
        raise ValidationError("Baseline and current snapshot must be different.")
    if baseline["source"] != current["source"]:
        raise ValidationError(
            "Demo and live snapshots cannot be compared with each other.",
            {"baseline_source": baseline["source"], "current_source": current["source"]},
        )
    if baseline.get("account_id") and current.get("account_id") and baseline["account_id"] != current["account_id"]:
        raise ValidationError(
            "Snapshots belong to different AWS accounts.",
            {"baseline_account": baseline["account_id"], "current_account": current["account_id"]},
        )
    if baseline["created_at"] > current["created_at"]:
        raise ValidationError(
            "The baseline snapshot must be older than the current snapshot.",
            {"baseline_created_at": baseline["created_at"], "current_created_at": current["created_at"]},
        )

    report_id = comparison_report_id(baseline["snapshot_id"], current["snapshot_id"])
    context = {
        "report_id": report_id,
        "category": "drift",
        "thresholds": thresholds,
        "account_id": current.get("account_id") or baseline.get("account_id"),
        "source": current["source"],
        "baseline_snapshot_id": baseline["snapshot_id"],
        "current_snapshot_id": current["snapshot_id"],
        "detected_at": detected_at or _now_iso(),
    }

    base_roles = {r["role_name"]: r for r in baseline["roles"]}
    cur_roles = {r["role_name"]: r for r in current["roles"]}
    drafts: list[dict] = []
    for name in sorted(set(base_roles) | set(cur_roles)):
        base, cur = base_roles.get(name), cur_roles.get(name)
        if base is None:
            drafts.append(config_changes.role_created(cur, context["account_id"]))
        elif cur is None:
            drafts.append(config_changes.role_deleted(base))
        elif base.get("role_id") and cur.get("role_id") and base["role_id"] != cur["role_id"]:
            # Same name, different unique ID: the role was deleted and recreated.
            deleted = config_changes.role_deleted(base)
            deleted["key"] = "recreated-old"
            created = config_changes.role_created(cur, context["account_id"])
            created["key"] = "recreated-new"
            drafts += [deleted, created]
        else:
            drafts += _role_drafts(base, cur, baseline, current)

    findings = _sort([finalize_finding(d, context) for d in drafts])
    return {
        "schema_version": SCHEMA_VERSION,
        "report_id": report_id,
        "report_type": "comparison",
        "source": current["source"],
        "account_id": context["account_id"],
        "baseline_snapshot_id": baseline["snapshot_id"],
        "current_snapshot_id": current["snapshot_id"],
        "generated_at": context["detected_at"],
        "summary": build_summary(findings),
        "findings": findings,
    }


def analyze_snapshot(snapshot: dict, thresholds: RiskThresholds, detected_at: str | None = None) -> dict:
    report_id = analysis_report_id(snapshot["snapshot_id"])
    context = {
        "report_id": report_id,
        "category": "posture",
        "thresholds": thresholds,
        "account_id": snapshot.get("account_id"),
        "source": snapshot["source"],
        "baseline_snapshot_id": None,
        "current_snapshot_id": snapshot["snapshot_id"],
        "detected_at": detected_at or _now_iso(),
    }
    drafts = []
    for role in snapshot["roles"]:
        drafts += analyze_role_posture(role, snapshot.get("account_id"), snapshot.get("collection_errors"))
    findings = _sort([finalize_finding(d, context) for d in drafts])
    return {
        "schema_version": SCHEMA_VERSION,
        "report_id": report_id,
        "report_type": "analysis",
        "source": snapshot["source"],
        "account_id": snapshot.get("account_id"),
        "baseline_snapshot_id": None,
        "current_snapshot_id": snapshot["snapshot_id"],
        "generated_at": context["detected_at"],
        "summary": build_summary(findings),
        "findings": findings,
    }
