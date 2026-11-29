"""Deterministic configuration-change detection between two role versions.

Covers role creation/deletion, managed policy attach/detach and version
changes, inline policy add/remove/modify, permissions boundary changes,
session duration changes, metadata-only changes and data-collection gaps.

These are exact comparisons of normalized snapshot data. Risk factors added
from policy *content* (for example a newly attached policy that allows '*')
describe what the policy grants, not whether the role was misused.
"""

from __future__ import annotations

from common.policy import canonical_json
from detection.permissions import document_actions_resources, permission_factors, role_statements
from detection.trust_drift import trust_posture


def _draft(finding_type, classification, role, key, previous, current, evidence, factors, confidence="high", uncertainty=None):
    return {
        "finding_type": finding_type,
        "classification": classification,
        "analysis_method": "deterministic",
        "role_name": role["role_name"],
        "role_arn": role.get("arn"),
        "key": key,
        "previous_state": previous,
        "current_state": current,
        "evidence": evidence,
        "factors": factors,
        "confidence": confidence,
        "uncertainty": uncertainty or [],
    }


def _content_factors(document: dict | None, status: str) -> tuple[list[dict], list[str], dict]:
    if status != "ok" or document is None:
        return (
            [{"id": "incomplete_data", "detail": f"Policy document is {status}."}],
            [f"The policy document is {status}; its permissions could not be analyzed."],
            {},
        )
    actions, resources, uses_not = document_actions_resources(document)
    factors = permission_factors(actions, resources)
    if uses_not:
        factors.append({"id": "not_action_or_not_resource", "detail": "The policy uses NotAction or NotResource."})
    summary = {"allowed_actions": actions[:50], "resources": resources[:50], "uses_not_action_or_not_resource": uses_not}
    return factors, [], summary


def _policy_view(policy: dict) -> dict:
    view = {k: v for k, v in policy.items() if k != "document"}
    view["statement_count"] = len((policy.get("document") or {}).get("Statement", []))
    return view


def role_created(role: dict, account_id: str | None) -> dict:
    grants = [g for g in role_statements(role) if g.effect == "Allow"]
    actions = sorted({a for g in grants for a in g.actions}, key=str.lower)
    resources = sorted({r for g in grants for r in g.resources})
    factors = [{"id": "role_created", "detail": f"Role {role['role_name']} did not exist in the baseline."}]
    factors += permission_factors(actions, resources)
    trust = trust_posture(role, account_id)
    for entry in trust:
        if entry["kind"] == "wildcard" and not entry["constrained"]:
            factors.append({"id": "public_trust_principal", "detail": "The new role trusts Principal '*' without constraints."})
        elif entry["kind"] == "cross_account":
            factors.append({"id": "cross_account_trust", "detail": f"Trusts external principal {entry['principal']}."})
            if entry["unconditioned"]:
                factors.append({"id": "no_trust_conditions", "detail": "Cross-account trust without conditions."})
    risky = any(f["id"] not in ("role_created",) for f in factors)
    return _draft(
        "role_created",
        "potential_privilege_expansion" if risky else "configuration_change",
        role,
        "created",
        None,
        {
            "arn": role.get("arn"),
            "create_date": role.get("create_date"),
            "attached_managed_policies": [p["policy_name"] for p in role.get("attached_managed_policies", [])],
            "inline_policies": [p["policy_name"] for p in role.get("inline_policies", [])],
        },
        {
            "allowed_actions": actions[:50],
            "resources": resources[:50],
            "trusted_principals": [
                {"principal_type": e["principal_type"], "principal": e["principal"], "kind": e["kind"]} for e in trust
            ],
        },
        factors,
    )


def role_deleted(role: dict) -> dict:
    return _draft(
        "role_deleted",
        "permission_reduction",
        role,
        "deleted",
        {
            "arn": role.get("arn"),
            "attached_managed_policies": [p["policy_name"] for p in role.get("attached_managed_policies", [])],
        },
        None,
        {"deleted_role_arn": role.get("arn"), "role_id": role.get("role_id")},
        [{"id": "permission_reduction", "detail": "The role and all of its permissions were removed."}],
    )


def managed_policy_changes(base: dict, cur: dict) -> list[dict]:
    drafts = []
    base_map = {p["policy_arn"]: p for p in base.get("attached_managed_policies", [])}
    cur_map = {p["policy_arn"]: p for p in cur.get("attached_managed_policies", [])}

    for arn in sorted(set(cur_map) - set(base_map)):
        policy = cur_map[arn]
        factors, uncertainty, summary = _content_factors(policy.get("document"), policy.get("document_status"))
        factors.insert(0, {"id": "policy_attached", "detail": f"{policy['policy_name']} attached."})
        risky = any(f["id"] not in ("policy_attached", "incomplete_data") for f in factors)
        drafts.append(
            _draft(
                "managed_policy_attached",
                "potential_privilege_expansion" if risky else "configuration_change",
                cur,
                f"attach:{arn}",
                {"attached": False},
                _policy_view(policy),
                {"policy_arn": arn, "is_aws_managed": policy["is_aws_managed"], "policy_grants": summary},
                factors,
                "low" if uncertainty else "high",
                uncertainty,
            )
        )

    for arn in sorted(set(base_map) - set(cur_map)):
        policy = base_map[arn]
        drafts.append(
            _draft(
                "managed_policy_detached",
                "permission_reduction",
                cur,
                f"detach:{arn}",
                _policy_view(policy),
                {"attached": False},
                {"policy_arn": arn, "is_aws_managed": policy["is_aws_managed"]},
                [{"id": "permission_reduction", "detail": f"{policy['policy_name']} detached."}],
            )
        )

    for arn in sorted(set(base_map) & set(cur_map)):
        before, after = base_map[arn], cur_map[arn]
        version_changed = before.get("default_version_id") != after.get("default_version_id")
        doc_changed = (
            before.get("document_status") == "ok"
            and after.get("document_status") == "ok"
            and canonical_json(before.get("document")) != canonical_json(after.get("document"))
        )
        if version_changed or doc_changed:
            drafts.append(
                _draft(
                    "managed_policy_version_changed",
                    "configuration_change",
                    cur,
                    f"version:{arn}",
                    {"default_version_id": before.get("default_version_id")},
                    {"default_version_id": after.get("default_version_id")},
                    {
                        "policy_arn": arn,
                        "policy_name": after["policy_name"],
                        "version_changed": version_changed,
                        "document_changed": doc_changed,
                        "note": "Permission-level effects of this change are reported by action and resource expansion findings.",
                    },
                    [{"id": "policy_modified", "detail": f"{after['policy_name']} default version or content changed."}],
                )
            )
    return drafts


def inline_policy_changes(base: dict, cur: dict) -> list[dict]:
    drafts = []
    base_map = {p["policy_name"]: p for p in base.get("inline_policies", [])}
    cur_map = {p["policy_name"]: p for p in cur.get("inline_policies", [])}

    for name in sorted(set(cur_map) - set(base_map)):
        policy = cur_map[name]
        factors, uncertainty, summary = _content_factors(policy.get("document"), policy.get("document_status"))
        factors.insert(0, {"id": "policy_attached", "detail": f"Inline policy {name} added."})
        risky = any(f["id"] not in ("policy_attached", "incomplete_data") for f in factors)
        drafts.append(
            _draft(
                "inline_policy_added",
                "potential_privilege_expansion" if risky else "configuration_change",
                cur,
                f"inline-add:{name}",
                None,
                {"policy_name": name, "document": policy.get("document")},
                {"policy_name": name, "policy_grants": summary},
                factors,
                "low" if uncertainty else "high",
                uncertainty,
            )
        )

    for name in sorted(set(base_map) - set(cur_map)):
        drafts.append(
            _draft(
                "inline_policy_removed",
                "permission_reduction",
                cur,
                f"inline-remove:{name}",
                {"policy_name": name, "document": base_map[name].get("document")},
                None,
                {"policy_name": name},
                [{"id": "permission_reduction", "detail": f"Inline policy {name} removed."}],
            )
        )

    for name in sorted(set(base_map) & set(cur_map)):
        before, after = base_map[name], cur_map[name]
        if before.get("document_status") != "ok" or after.get("document_status") != "ok":
            continue
        if canonical_json(before["document"]) != canonical_json(after["document"]):
            drafts.append(
                _draft(
                    "inline_policy_modified",
                    "configuration_change",
                    cur,
                    f"inline-modify:{name}",
                    {"policy_name": name, "document": before["document"]},
                    {"policy_name": name, "document": after["document"]},
                    {
                        "policy_name": name,
                        "note": "Permission-level effects of this change are reported by action and resource expansion findings.",
                    },
                    [{"id": "policy_modified", "detail": f"Inline policy {name} content changed."}],
                )
            )
    return drafts


def boundary_changes(base: dict, cur: dict) -> list[dict]:
    before, after = base.get("permissions_boundary"), cur.get("permissions_boundary")
    if before is None and after is None:
        return []
    if before is None:
        return [
            _draft(
                "permissions_boundary_change",
                "permission_reduction",
                cur,
                "boundary",
                None,
                _policy_view(after),
                {"change": "boundary_added", "policy_arn": after["policy_arn"]},
                [{"id": "permission_reduction", "detail": f"Boundary {after['policy_name']} now caps the role's permissions."}],
            )
        ]
    if after is None:
        return [
            _draft(
                "permissions_boundary_change",
                "restrictive_control_removed",
                cur,
                "boundary",
                _policy_view(before),
                None,
                {"change": "boundary_removed", "policy_arn": before["policy_arn"]},
                [
                    {"id": "boundary_removed", "detail": f"Boundary {before['policy_name']} was removed."},
                    {"id": "restrictive_control_removed", "detail": "Identity policies are no longer capped by a boundary."},
                ],
            )
        ]
    arn_changed = before["policy_arn"] != after["policy_arn"]
    doc_changed = (
        before.get("document_status") == "ok"
        and after.get("document_status") == "ok"
        and canonical_json(before.get("document")) != canonical_json(after.get("document"))
    )
    version_changed = before.get("default_version_id") != after.get("default_version_id")
    if not (arn_changed or doc_changed or version_changed):
        return []
    uncertainty = ["Whether the new boundary is broader was not evaluated; compare the two boundary documents."]
    return [
        _draft(
            "permissions_boundary_change",
            "configuration_change",
            cur,
            "boundary",
            _policy_view(before),
            _policy_view(after),
            {
                "change": "boundary_replaced" if arn_changed else "boundary_document_changed",
                "previous_policy_arn": before["policy_arn"],
                "current_policy_arn": after["policy_arn"],
                "previous_document": before.get("document"),
                "current_document": after.get("document"),
            },
            [{"id": "boundary_changed", "detail": "The permissions boundary policy changed."}],
            "medium",
            uncertainty,
        )
    ]


def session_duration_change(base: dict, cur: dict) -> list[dict]:
    before, after = base.get("max_session_duration"), cur.get("max_session_duration")
    if before == after or before is None or after is None:
        return []
    increased = after > before
    return [
        _draft(
            "max_session_duration_change",
            "configuration_change" if increased else "permission_reduction",
            cur,
            "session",
            {"max_session_duration_seconds": before},
            {"max_session_duration_seconds": after},
            {"before_hours": round(before / 3600, 2), "after_hours": round(after / 3600, 2)},
            [
                {"id": "session_duration_increased", "detail": f"From {before}s to {after}s."}
                if increased
                else {"id": "permission_reduction", "detail": f"Reduced from {before}s to {after}s."}
            ],
        )
    ]


def metadata_changes(base: dict, cur: dict) -> list[dict]:
    changed = {}
    for field in ("description", "tags", "path"):
        if canonical_json(base.get(field)) != canonical_json(cur.get(field)):
            changed[field] = {"before": base.get(field), "after": cur.get(field)}
    if not changed:
        return []
    return [
        _draft(
            "role_metadata_change",
            "configuration_change",
            cur,
            "metadata",
            {k: v["before"] for k, v in changed.items()},
            {k: v["after"] for k, v in changed.items()},
            {
                "changed_fields": sorted(changed),
                "note": "Tags can matter if policies use attribute-based access control (aws:ResourceTag / aws:PrincipalTag).",
            },
            [{"id": "metadata_only", "detail": f"Changed: {', '.join(sorted(changed))}."}],
        )
    ]


def analysis_gap(role: dict, baseline_gaps: list[str], current_gaps: list[str], trust_gap: bool) -> list[dict]:
    if not (baseline_gaps or current_gaps or trust_gap):
        return []
    notes = []
    if trust_gap:
        notes.append("The trust policy is unavailable in at least one snapshot, so trust drift was not analyzed.")
    return [
        _draft(
            "analysis_gap",
            "analysis_gap",
            role,
            "gap",
            {"gaps": baseline_gaps},
            {"gaps": current_gaps},
            {"baseline_gaps": baseline_gaps, "current_gaps": current_gaps, "trust_policy_unavailable": trust_gap},
            [{"id": "incomplete_data", "detail": "Some configuration could not be collected."}],
            "low",
            notes + ["Missing data is not evidence that no risky configuration exists."],
        )
    ]
