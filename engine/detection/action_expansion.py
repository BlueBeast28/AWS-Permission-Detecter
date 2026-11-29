"""IAM action-expansion detection.

Approach (documented and deliberately conservative)
---------------------------------------------------
1. Gather every Allow statement from the role's inline and attached managed
   policies in both snapshots (role-level union; which policy grants an action
   is kept as evidence).
2. An action allowed in the current snapshot is "already allowed" when a
   baseline Allow action pattern provably covers it (identical, '*', a literal
   matched by a wildcard such as s3:Get* -> s3:GetObject, or a narrower
   prefix wildcard such as s3:Get* under s3:*). Matching is case-insensitive
   because IAM action names are.
3. If coverage cannot be decided (both sides wildcards of different shapes)
   the action is reported as a *potential* expansion requiring analysis.
4. New actions that appear only in Deny statements are never treated as an
   expansion. A new allowed action that is provably blocked by an
   unconditional current Deny on Resource '*' is listed separately as
   offset and does not raise the score.
5. Removing a Deny statement whose actions are no longer denied anywhere is
   reported as removal of a restrictive control.
6. New Allow statements using NotAction are flagged for manual review: they
   grant everything except a list and cannot be summarized safely.

Limitations: this is string-pattern reasoning over normalized documents. It
does not evaluate conditions, resource-based policies, SCPs, session
policies or permissions boundaries, and it does not expand wildcards against
the full AWS action catalog. Results are potential expansions, not proof of
effective access.
"""

from __future__ import annotations

from common.arn import UNKNOWN, YES, action_covers, best_coverage, has_wildcard
from detection.permissions import Grant, permission_factors, role_statements


def _allow_actions(grants: list[Grant]) -> dict[str, dict]:
    actions: dict[str, dict] = {}
    for grant in grants:
        if grant.effect != "Allow":
            continue
        for action in grant.actions:
            entry = actions.setdefault(
                action.lower(), {"action": action, "granted_by": set(), "resources": set(), "conditional": False}
            )
            entry["granted_by"].add(grant.source)
            if grant.not_resources:
                entry["resources"].update(f"NotResource:{r}" for r in grant.not_resources)
            else:
                entry["resources"].update(grant.resources)
            entry["conditional"] = entry["conditional"] or grant.has_condition
    return actions


def _unconditional_denies(grants: list[Grant]) -> list[str]:
    patterns = []
    for grant in grants:
        if grant.effect == "Deny" and not grant.has_condition and "*" in grant.resources:
            patterns.extend(grant.actions)
    return patterns


def _serialize(entry: dict) -> dict:
    return {
        "action": entry["action"],
        "granted_by": sorted(entry["granted_by"]),
        "resources": sorted(entry["resources"]),
        "conditional": entry["conditional"],
    }


def _grant_view(grant: Grant) -> dict:
    view = {"effect": grant.effect, "source": grant.source}
    if grant.actions:
        view["actions"] = list(grant.actions)
    if grant.not_actions:
        view["not_actions"] = list(grant.not_actions)
    if grant.resources:
        view["resources"] = list(grant.resources)
    if grant.not_resources:
        view["not_resources"] = list(grant.not_resources)
    view["has_condition"] = grant.has_condition
    return view


def analyze_action_changes(baseline: list[Grant], current: list[Grant]) -> dict:
    """Compare allowed actions between two statement sets. Pure function; no AWS access."""
    base_actions = _allow_actions(baseline)
    cur_actions = _allow_actions(current)
    base_patterns = list(base_actions)

    new_actions, needs_review = [], []
    for key in sorted(cur_actions):
        if key in base_actions:
            continue
        coverage = best_coverage(action_covers(pattern, key) for pattern in base_patterns)
        if coverage == YES:
            continue
        (needs_review if coverage == UNKNOWN else new_actions).append(cur_actions[key])

    denies = _unconditional_denies(current)
    effective, offset = [], []
    for entry in new_actions:
        blocked = any(action_covers(pattern, entry["action"]) == YES for pattern in denies)
        (offset if blocked else effective).append(entry)

    base_deny = {g.key(): g for g in baseline if g.effect == "Deny"}
    cur_deny = {g.key(): g for g in current if g.effect == "Deny"}
    current_deny_actions = [a for g in cur_deny.values() for a in g.actions]
    removed_restrictions = []
    for key, grant in sorted(base_deny.items()):
        if key in cur_deny:
            continue
        no_longer_denied = [
            action
            for action in grant.actions
            if best_coverage(action_covers(p, action) for p in current_deny_actions) != YES
        ]
        if no_longer_denied or grant.not_actions:
            view = _grant_view(grant)
            view["no_longer_denied"] = no_longer_denied
            removed_restrictions.append(view)

    added_deny_actions = sorted(
        {a for key, g in cur_deny.items() if key not in base_deny for a in g.actions}, key=str.lower
    )

    base_not_action = {g.key() for g in baseline if g.effect == "Allow" and g.not_actions}
    new_not_action = [
        _grant_view(g) for g in current if g.effect == "Allow" and g.not_actions and g.key() not in base_not_action
    ]

    return {
        "baseline_allowed_actions": sorted((e["action"] for e in base_actions.values()), key=str.lower),
        "current_allowed_actions": sorted((e["action"] for e in cur_actions.values()), key=str.lower),
        "new_actions": [_serialize(e) for e in effective],
        "actions_requiring_review": [_serialize(e) for e in needs_review],
        "new_actions_offset_by_deny": [_serialize(e) for e in offset],
        "removed_deny_restrictions": removed_restrictions,
        "added_deny_actions": added_deny_actions,
        "new_not_action_statements": new_not_action,
    }


def detect_action_expansion(
    baseline_role: dict,
    current_role: dict,
    baseline_gaps: list[str] | None = None,
    current_gaps: list[str] | None = None,
) -> list[dict]:
    baseline_gaps = baseline_gaps or []
    current_gaps = current_gaps or []
    result = analyze_action_changes(role_statements(baseline_role), role_statements(current_role))

    expanded = result["new_actions"] + result["actions_requiring_review"]
    if not (
        expanded
        or result["removed_deny_restrictions"]
        or result["new_not_action_statements"]
        or result["new_actions_offset_by_deny"]
    ):
        return []

    factors: list[dict] = []
    uncertainty: list[str] = []
    if expanded:
        names = [e["action"] for e in expanded]
        factors.append({"id": "action_expansion", "detail": f"Newly allowed: {', '.join(names[:10])}."})
        resources = sorted({r for e in expanded for r in e["resources"]})
        factors.extend(permission_factors(names, resources))
    if result["new_not_action_statements"]:
        factors.append({"id": "not_action_or_not_resource", "detail": "A new Allow statement uses NotAction."})
        uncertainty.append("Allow + NotAction grants every action except those listed; the full set was not enumerated.")
    if result["removed_deny_restrictions"]:
        factors.append(
            {"id": "restrictive_control_removed", "detail": f"{len(result['removed_deny_restrictions'])} Deny statement(s) removed."}
        )
    if not factors:
        factors.append({"id": "policy_modified", "detail": "New allowed actions are blocked by an existing Deny."})

    heuristic = bool(result["actions_requiring_review"]) or bool(result["new_not_action_statements"]) or any(
        has_wildcard(e["action"]) for e in expanded
    )
    if result["actions_requiring_review"]:
        uncertainty.append(
            "Some wildcard actions could not be compared with the baseline patterns and are potential expansions."
        )
    if any(e["conditional"] for e in expanded):
        uncertainty.append("Some new actions are granted under Conditions that were not evaluated.")
    if result["new_actions_offset_by_deny"]:
        uncertainty.append("Some new actions appear to be blocked by an unconditional Deny and were not scored.")

    confidence = "medium" if heuristic else "high"
    if baseline_gaps or current_gaps:
        confidence = "low"
        uncertainty.append("Some policy documents were unavailable, so the comparison is incomplete.")

    if expanded or result["new_not_action_statements"]:
        classification = "potential_privilege_expansion"
    elif result["removed_deny_restrictions"]:
        classification = "restrictive_control_removed"
    else:
        classification = "configuration_change"

    evidence = {
        "new_actions": result["new_actions"],
        "actions_requiring_review": result["actions_requiring_review"],
        "new_actions_offset_by_deny": result["new_actions_offset_by_deny"],
        "removed_deny_restrictions": result["removed_deny_restrictions"],
        "added_deny_actions": result["added_deny_actions"],
        "new_not_action_statements": result["new_not_action_statements"],
        "baseline_gaps": baseline_gaps,
        "current_gaps": current_gaps,
    }
    return [
        {
            "finding_type": "action_expansion",
            "classification": classification,
            "analysis_method": "heuristic" if heuristic else "deterministic",
            "role_name": current_role["role_name"],
            "role_arn": current_role.get("arn"),
            "key": "actions",
            "previous_state": {"allowed_actions": result["baseline_allowed_actions"]},
            "current_state": {"allowed_actions": result["current_allowed_actions"]},
            "evidence": evidence,
            "factors": factors,
            "confidence": confidence,
            "uncertainty": uncertainty,
        }
    ]

