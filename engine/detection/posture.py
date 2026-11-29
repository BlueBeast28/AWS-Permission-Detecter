"""Single-snapshot posture analysis (used by `main.py analyze`).

These rules flag configurations that are commonly risky regardless of
drift. They are heuristics: an administrator role or a cross-account trust
can be intentional, so findings are 'risky_configuration', never confirmed
vulnerabilities.
"""

from __future__ import annotations

from common.arn import YES, action_covers
from detection.permissions import grants_full_admin, role_policy_gaps, role_statements
from detection.trust_drift import trust_posture

RULES = {
    "full_admin": "Role allows all actions on all resources",
    "public_trust": "Trust policy allows any AWS principal without constraints",
    "constrained_wildcard_trust": "Trust policy uses a wildcard principal limited by conditions",
    "unconditioned_cross_account_trust": "Cross-account trust without conditions",
    "oidc_without_subject": "OIDC trust without a subject condition",
    "passrole_any_resource": "iam:PassRole allowed on any role",
    "not_action_allow": "Allow statement uses NotAction",
}


def _draft(rule_id, role, evidence, factors, confidence="high", uncertainty=None, method="deterministic"):
    return {
        "finding_type": "posture_risk",
        "classification": "risky_configuration",
        "analysis_method": method,
        "role_name": role["role_name"],
        "role_arn": role.get("arn"),
        "key": rule_id,
        "previous_state": None,
        "current_state": evidence.get("state"),
        "evidence": {"rule_id": rule_id, "rule": RULES[rule_id], **evidence},
        "factors": factors,
        "confidence": confidence,
        "uncertainty": uncertainty or [],
    }


def analyze_role_posture(role: dict, account_id: str | None, collection_errors: list[dict] | None = None) -> list[dict]:
    drafts = []
    grants = role_statements(role)
    allow = [g for g in grants if g.effect == "Allow"]

    full_admin = grants_full_admin(grants)
    if full_admin:
        sources = sorted({g.source for g in allow if "*" in g.actions and "*" in g.resources})
        drafts.append(
            _draft(
                "full_admin",
                role,
                {"granted_by": sources, "state": {"Action": "*", "Resource": "*"}},
                [
                    {"id": "full_admin_grant", "detail": f"Granted by {', '.join(sources)}."},
                    {"id": "wildcard_action", "detail": "Action '*'."},
                    {"id": "wildcard_resource", "detail": "Resource '*'."},
                ],
            )
        )

    if not full_admin:
        passrole = [
            g
            for g in allow
            if "*" in g.resources and any(action_covers(a, "iam:PassRole") == YES for a in g.actions)
        ]
        if passrole:
            drafts.append(
                _draft(
                    "passrole_any_resource",
                    role,
                    {
                        "granted_by": sorted({g.source for g in passrole}),
                        "conditional": any(g.has_condition for g in passrole),
                        "state": {"Action": "iam:PassRole", "Resource": "*"},
                    },
                    [
                        {"id": "privilege_escalation_action", "detail": "iam:PassRole on Resource '*'."},
                        {"id": "wildcard_resource", "detail": "Any role in the account can be passed to a service."},
                    ],
                    "medium" if any(g.has_condition for g in passrole) else "high",
                    ["A Condition such as iam:PassedToService may limit this; conditions were not evaluated."]
                    if any(g.has_condition for g in passrole)
                    else [],
                )
            )

    not_action = [g for g in allow if g.not_actions]
    if not_action:
        drafts.append(
            _draft(
                "not_action_allow",
                role,
                {
                    "statements": [
                        {"not_actions": list(g.not_actions), "resources": list(g.resources), "source": g.source}
                        for g in not_action
                    ],
                    "state": "Allow + NotAction",
                },
                [{"id": "not_action_or_not_resource", "detail": "Allows everything except the listed actions."}],
                "medium",
                ["The effective action set of NotAction was not enumerated."],
                "heuristic",
            )
        )

    for entry in trust_posture(role, account_id):
        state = {"principal_type": entry["principal_type"], "principal": entry["principal"], "conditions": entry["conditions"]}
        if entry["kind"] == "wildcard":
            if not entry["constrained"]:
                drafts.append(
                    _draft(
                        "public_trust",
                        role,
                        {"principal": entry["principal"], "state": state},
                        [
                            {"id": "public_trust_principal", "detail": "Principal '*' without constraining conditions."},
                            {"id": "cross_account_trust", "detail": "Any AWS account matches '*'."},
                        ],
                    )
                )
            else:
                drafts.append(
                    _draft(
                        "constrained_wildcard_trust",
                        role,
                        {"principal": entry["principal"], "state": state},
                        [{"id": "constrained_wildcard_trust", "detail": "Wildcard principal limited by conditions."}],
                        "medium",
                        ["The breadth of the constraining conditions was not evaluated."],
                        "heuristic",
                    )
                )
        elif entry["kind"] == "cross_account" and entry["unconditioned"]:
            drafts.append(
                _draft(
                    "unconditioned_cross_account_trust",
                    role,
                    {"principal": entry["principal"], "state": state},
                    [
                        {"id": "cross_account_trust", "detail": f"Trusts {entry['principal']}."},
                        {"id": "no_trust_conditions", "detail": "No ExternalId or other condition."},
                    ],
                )
            )
        elif entry["kind"] == "federated_oidc" and not entry["has_oidc_sub"]:
            drafts.append(
                _draft(
                    "oidc_without_subject",
                    role,
                    {"principal": entry["principal"], "state": state},
                    [
                        {"id": "oidc_subject_unrestricted", "detail": "No ':sub' condition on the OIDC trust."},
                        {"id": "federated_trust_change", "detail": f"Federated provider {entry['principal']}."},
                    ],
                )
            )

    # Several cross-account principals share one rule id, so make keys unique.
    for draft in drafts:
        principal = draft["evidence"].get("principal")
        if principal:
            draft["key"] = f"{draft['key']}:{principal}"

    gaps = role_policy_gaps(role, collection_errors)
    if gaps or role.get("trust_policy_status") != "ok":
        drafts.append(
            {
                "finding_type": "analysis_gap",
                "classification": "analysis_gap",
                "analysis_method": "deterministic",
                "role_name": role["role_name"],
                "role_arn": role.get("arn"),
                "key": "gap",
                "previous_state": None,
                "current_state": {"gaps": gaps, "trust_policy_status": role.get("trust_policy_status")},
                "evidence": {"current_gaps": gaps, "trust_policy_status": role.get("trust_policy_status")},
                "factors": [{"id": "incomplete_data", "detail": "Some configuration could not be collected."}],
                "confidence": "low",
                "uncertainty": ["Missing data is not evidence that no risky configuration exists."],
            }
        )
    return drafts
