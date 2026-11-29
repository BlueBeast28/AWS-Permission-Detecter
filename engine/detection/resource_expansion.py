"""Resource-scope expansion detection.

For every action the role was already allowed in the baseline, compare the
resources that action applies to now with the resources it applied to before:

* "all_resources"        - the action now applies to Resource '*'.
* "broadened"            - a new resource pattern provably contains a baseline
                           pattern (e.g. bucket/reports/* -> bucket/*).
* "additional_resource"  - access to a resource that is unrelated to any
                           baseline resource for that action.
* "uncertain"            - wildcard shapes, policy variables (${aws:username})
                           or non-ARN values that this tool cannot compare
                           reliably. Reported with an uncertainty indicator,
                           never as a confirmed expansion.

Actions that are new in the current snapshot are handled by
action_expansion.py, so they are not double-counted here.

ARN comparison is field-by-field (partition, service, region, account,
resource) with IAM '*'/'?' wildcard semantics; it never relies on string
length or naive prefix checks. Service-specific semantics (for example S3
bucket vs object ARNs, or resource types that ignore the region field) are
not modelled, which is why some results are labelled uncertain.

This module also detects Allow statements that kept the same actions and
resources but lost their Condition block.
"""

from __future__ import annotations

from common.arn import UNKNOWN, YES, action_covers, best_coverage, resource_covers
from detection.permissions import Grant, permission_factors, role_statements


def _allow_with_actions(grants: list[Grant]) -> list[Grant]:
    return [g for g in grants if g.effect == "Allow" and g.actions]


def analyze_resource_changes(baseline: list[Grant], current: list[Grant]) -> dict:
    base_allow = [g for g in _allow_with_actions(baseline) if g.resources]
    base_not_resource = {g.key() for g in _allow_with_actions(baseline) if g.not_resources}

    entries: dict[tuple[str, str], dict] = {}
    not_resource_statements = []

    for grant in _allow_with_actions(current):
        if grant.not_resources:
            if grant.key() not in base_not_resource:
                not_resource_statements.append(
                    {
                        "actions": list(grant.actions),
                        "not_resources": list(grant.not_resources),
                        "source": grant.source,
                    }
                )
            continue
        for action in grant.actions:
            previous = set()
            for base in base_allow:
                if any(action_covers(pattern, action) == YES for pattern in base.actions):
                    previous.update(base.resources)
            if not previous:
                continue
            for resource in grant.resources:
                if resource in previous:
                    continue
                coverage = best_coverage(resource_covers(old, resource) for old in previous)
                if coverage == YES:
                    continue
                if coverage == UNKNOWN:
                    kind = "uncertain"
                elif resource == "*":
                    kind = "all_resources"
                elif any(resource_covers(resource, old) == YES for old in previous):
                    kind = "broadened"
                else:
                    kind = "additional_resource"
                entry = entries.setdefault(
                    (resource, kind),
                    {
                        "resource": resource,
                        "kind": kind,
                        "actions": set(),
                        "granted_by": set(),
                        "previous_resources": set(),
                        "conditional": False,
                    },
                )
                entry["actions"].add(action)
                entry["granted_by"].add(grant.source)
                entry["previous_resources"].update(previous)
                entry["conditional"] = entry["conditional"] or grant.has_condition

    expansions = [
        {
            "resource": e["resource"],
            "kind": e["kind"],
            "actions": sorted(e["actions"], key=str.lower),
            "granted_by": sorted(e["granted_by"]),
            "previous_resources": sorted(e["previous_resources"]),
            "conditional": e["conditional"],
        }
        for _, e in sorted(entries.items())
    ]

    # Allow statements that lost their Condition but kept actions and resources.
    def shape(g: Grant):
        return (tuple(a.lower() for a in g.actions), g.resources, g.not_resources)

    current_shapes = {(shape(g), g.condition) for g in current if g.effect == "Allow"}
    removed_conditions = []
    for base in baseline:
        if base.effect != "Allow" or not base.has_condition:
            continue
        if (shape(base), base.condition) in current_shapes:
            continue
        if (shape(base), "") in current_shapes:
            removed_conditions.append(
                {
                    "actions": list(base.actions),
                    "resources": list(base.resources),
                    "removed_condition": base.condition,
                    "baseline_source": base.source,
                }
            )

    return {
        "expansions": expansions,
        "new_not_resource_statements": not_resource_statements,
        "removed_conditions": removed_conditions,
    }


def detect_resource_expansion(
    baseline_role: dict,
    current_role: dict,
    baseline_gaps: list[str] | None = None,
    current_gaps: list[str] | None = None,
) -> list[dict]:
    baseline_gaps = baseline_gaps or []
    current_gaps = current_gaps or []
    result = analyze_resource_changes(role_statements(baseline_role), role_statements(current_role))
    drafts: list[dict] = []
    gaps_present = bool(baseline_gaps or current_gaps)

    expansions = result["expansions"]
    not_resource = result["new_not_resource_statements"]
    if expansions or not_resource:
        certain = [e for e in expansions if e["kind"] != "uncertain"]
        uncertain = [e for e in expansions if e["kind"] == "uncertain"]
        factors: list[dict] = []
        uncertainty: list[str] = []
        if certain:
            resources = [e["resource"] for e in certain]
            factors.append(
                {"id": "resource_scope_expansion", "detail": f"New resource scope: {', '.join(resources[:6])}."}
            )
            actions = sorted({a for e in certain for a in e["actions"]}, key=str.lower)
            content = permission_factors(actions, resources)
            # Wildcard *actions* were already present in the baseline here; only resource
            # breadth and the sensitivity of the affected actions are new.
            factors.extend(f for f in content if f["id"] not in ("wildcard_action", "full_admin_grant"))
        if uncertain:
            if not certain:
                factors.append(
                    {"id": "resource_scope_expansion", "detail": "Resource patterns changed in ways that may broaden access."}
                )
            uncertainty.append(
                "Some resource patterns use wildcards, policy variables or non-ARN values that could not be "
                "compared reliably; they are potential expansions requiring manual review."
            )
        if not_resource:
            factors.append({"id": "not_action_or_not_resource", "detail": "A new Allow statement uses NotResource."})
            uncertainty.append("Allow + NotResource applies to every resource except those listed.")
        if any(e["conditional"] for e in expansions):
            uncertainty.append("Some broadened statements carry Conditions that were not evaluated.")

        # Certain entries were proven with exact or prefix-wildcard coverage; only
        # undecidable patterns and NotResource make the result heuristic.
        heuristic = bool(uncertain) or bool(not_resource)
        confidence = "low" if gaps_present else ("medium" if heuristic else "high")
        if gaps_present:
            uncertainty.append("Some policy documents were unavailable, so the comparison is incomplete.")

        drafts.append(
            {
                "finding_type": "resource_expansion",
                "classification": "potential_privilege_expansion",
                "analysis_method": "heuristic" if heuristic else "deterministic",
                "role_name": current_role["role_name"],
                "role_arn": current_role.get("arn"),
                "key": "resources",
                "previous_state": {
                    "resources_for_changed_actions": sorted({r for e in expansions for r in e["previous_resources"]})
                },
                "current_state": {"new_resource_scope": sorted({e["resource"] for e in expansions})},
                "evidence": {
                    "expansions": expansions,
                    "new_not_resource_statements": not_resource,
                    "baseline_gaps": baseline_gaps,
                    "current_gaps": current_gaps,
                },
                "factors": factors,
                "confidence": confidence,
                "uncertainty": uncertainty,
            }
        )

    if result["removed_conditions"]:
        actions = sorted({a for c in result["removed_conditions"] for a in c["actions"]}, key=str.lower)
        resources = sorted({r for c in result["removed_conditions"] for r in c["resources"]})
        factors = [
            {"id": "condition_removed", "detail": f"{len(result['removed_conditions'])} Allow statement(s) lost their Condition."},
            {"id": "restrictive_control_removed", "detail": "A condition that limited when access applies was removed."},
        ]
        factors.extend(
            f for f in permission_factors(actions, resources) if f["id"] in ("sensitive_service", "write_or_delete_access")
        )
        drafts.append(
            {
                "finding_type": "permission_condition_removed",
                "classification": "restrictive_control_removed",
                "analysis_method": "deterministic",
                "role_name": current_role["role_name"],
                "role_arn": current_role.get("arn"),
                "key": "conditions",
                "previous_state": {"conditional_statements": result["removed_conditions"]},
                "current_state": {"conditional_statements": "Same actions and resources without a Condition block"},
                "evidence": {
                    "removed_conditions": result["removed_conditions"],
                    "baseline_gaps": baseline_gaps,
                    "current_gaps": current_gaps,
                },
                "factors": factors,
                "confidence": "low" if gaps_present else "high",
                "uncertainty": ["Condition semantics were compared textually, not evaluated."],
            }
        )
    return drafts
