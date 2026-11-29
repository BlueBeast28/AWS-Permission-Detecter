"""Deterministic risk scoring (0-100).

Method
------
1. Each detector attaches named risk factors to a finding. Every factor has a
   fixed number of points defined in FACTORS below.
2. raw_points = sum of the points of the distinct factors present.
3. score = round_half_up(min(raw_points, 100) * confidence_multiplier)
   where the multiplier is 1.0 (high), 0.85 (medium) or 0.7 (low confidence).
4. severity comes from configurable thresholds (default: critical >= 90,
   high >= 70, medium >= 40, low >= 1, informational = 0).

The same inputs always give the same score. The score is a prioritization aid
for this tool; it is not CVSS or any other validated industry measurement, and
a high score does not mean a role has been exploited or compromised.
"""

from __future__ import annotations

from config import RiskThresholds

SEVERITIES = ("critical", "high", "medium", "low", "informational")
CONFIDENCE_MULTIPLIERS = {"high": 1.0, "medium": 0.85, "low": 0.7}

# id: (label, points, description)
FACTORS: dict[str, tuple[str, int, str]] = {
    # Permission expansion
    "action_expansion": ("New allowed actions", 20, "The role is allowed actions it was not allowed before."),
    "resource_scope_expansion": ("Broader resource scope", 20, "Existing actions now apply to more resources."),
    "full_admin_grant": ("Full administrative access", 45, "An Allow statement grants Action '*' on Resource '*'."),
    "wildcard_action": ("Wildcard action", 20, "An allowed action uses a wildcard such as 's3:*' or '*'."),
    "wildcard_resource": ("Wildcard resource", 15, "An allowed statement applies to Resource '*'."),
    "sensitive_service": ("Sensitive service", 10, "Actions touch identity, key management, secrets or organization services."),
    "privilege_escalation_action": ("Privilege-escalation capable action", 20, "Actions such as iam:PassRole or iam:AttachRolePolicy can be used to gain further privileges."),
    "write_or_delete_access": ("Write or delete access", 10, "Actions can create, modify or delete resources or data."),
    "delete_access": ("Delete or destroy actions", 15, "Actions can permanently delete data or resources (for example s3:DeleteObject)."),
    "privileged_role_context": ("Privileged role", 20, "The affected role holds administrative or privilege-escalation permissions, so access to it is more valuable."),
    "not_action_or_not_resource": ("NotAction / NotResource grant", 10, "Allow statements using NotAction or NotResource grant everything except a list, which is easy to over-grant."),
    "restrictive_control_removed": ("Restrictive control removed", 20, "A Deny statement, permissions boundary or condition that limited access was removed."),
    "condition_removed": ("Allow condition removed", 15, "An Allow statement lost the Condition block that restricted when it applies."),
    # Trust policy
    "public_trust_principal": ("Wildcard trust principal without constraints", 50, "Any AWS principal may attempt to assume the role and no constraining condition was found."),
    "constrained_wildcard_trust": ("Wildcard trust principal with constraints", 15, "The trust policy uses a wildcard principal, limited by conditions such as aws:PrincipalOrgID."),
    "cross_account_trust": ("Cross-account trust", 30, "A principal from a different AWS account can assume the role."),
    "no_trust_conditions": ("Unconditioned trust", 15, "The trust statement for the new principal has no Condition block."),
    "trust_condition_weakened": ("Trust condition weakened", 20, "A condition key that restricted role assumption was removed or broadened."),
    "external_id_removed": ("External ID requirement removed", 25, "sts:ExternalId protection against the confused-deputy problem was removed or changed."),
    "mfa_requirement_removed": ("MFA requirement removed", 25, "A condition requiring multi-factor authentication was removed."),
    "federated_trust_change": ("Federated trust change", 15, "A SAML or OIDC identity provider trust changed."),
    "oidc_subject_unrestricted": ("OIDC trust without subject restriction", 35, "An OIDC provider can assume the role without a 'sub' condition, so any identity from that provider may qualify."),
    "wildcard_condition_value": ("Wildcard in condition value", 15, "A trust condition value now contains a wildcard."),
    "same_account_principal_trust": ("New same-account principal", 10, "A principal in the same account was added to the trust policy."),
    "new_service_trust": ("New service principal", 5, "An AWS service was added to the trust policy."),
    # Configuration changes
    "role_created": ("Role created", 5, "A new role exists that was not in the baseline."),
    "policy_attached": ("Policy attached or added", 5, "A policy was attached to the role or an inline policy was added."),
    "policy_modified": ("Policy content or version changed", 5, "A policy document or its default version changed."),
    "boundary_removed": ("Permissions boundary removed", 30, "The permissions boundary that capped the role's maximum permissions was removed."),
    "boundary_changed": ("Permissions boundary changed", 10, "The role now uses a different permissions boundary policy."),
    "session_duration_increased": ("Longer session duration", 10, "Credentials issued for the role stay valid for longer."),
    # Non-scoring context factors (0 points) keep the reasoning visible.
    "permission_reduction": ("Permission reduction", 0, "Access was removed; this usually lowers risk."),
    "metadata_only": ("Metadata only", 0, "Only descriptive metadata changed; permissions are unaffected."),
    "incomplete_data": ("Incomplete data", 0, "Part of the configuration could not be collected, so analysis is incomplete."),
}


def severity_for(score: int, thresholds: RiskThresholds) -> str:
    if score >= thresholds.critical:
        return "critical"
    if score >= thresholds.high:
        return "high"
    if score >= thresholds.medium:
        return "medium"
    if score >= 1:
        return "low"
    return "informational"


def factor_catalog() -> list[dict]:
    return [
        {"id": fid, "label": label, "points": points, "description": description}
        for fid, (label, points, description) in FACTORS.items()
    ]


def score_finding(
    factors: list[dict],
    confidence: str = "high",
    uncertainty: list[str] | None = None,
    thresholds: RiskThresholds | None = None,
    evidence: dict | None = None,
) -> dict:
    """Score a finding from its factors.

    factors: [{"id": <FACTORS key>, "detail": <why it applies>}]. Duplicated
    ids count once (the first detail is kept). Unknown ids raise ValueError
    because they indicate a programming error in a detector.
    Missing or empty evidence lowers confidence to 'low' and is noted.
    """
    thresholds = (thresholds or RiskThresholds()).validate()
    if confidence not in CONFIDENCE_MULTIPLIERS:
        raise ValueError(f"Unknown confidence level: {confidence}")
    uncertainty = list(uncertainty or [])

    if not evidence:
        if confidence != "low":
            confidence = "low"
        uncertainty.append("No supporting evidence was attached to this finding, so confidence is low.")

    applied: list[dict] = []
    seen = set()
    for factor in factors or []:
        fid = factor.get("id")
        if fid not in FACTORS:
            raise ValueError(f"Unknown risk factor: {fid}")
        if fid in seen:
            continue
        seen.add(fid)
        label, points, description = FACTORS[fid]
        applied.append({"id": fid, "label": label, "points": points, "detail": factor.get("detail") or description})

    raw_points = sum(f["points"] for f in applied)
    multiplier = CONFIDENCE_MULTIPLIERS[confidence]
    # Integer arithmetic with round-half-up keeps scores identical across platforms.
    score = (min(raw_points, 100) * int(multiplier * 100) + 50) // 100
    score = max(0, min(100, score))
    severity = severity_for(score, thresholds)

    if not applied or raw_points == 0:
        reasoning = (
            "No risk-increasing factors were identified. The finding is recorded for visibility "
            "as an informational configuration observation."
        )
    else:
        parts = ", ".join(f"{f['label']} (+{f['points']})" for f in applied if f["points"])
        capped = " capped at 100" if raw_points > 100 else ""
        reasoning = (
            f"Score {score}/100 ({severity}) from: {parts}. Raw total {raw_points}{capped}, "
            f"multiplied by {multiplier} for {confidence} confidence. "
            "This is a prioritization heuristic, not proof of exploitability."
        )

    return {
        "score": score,
        "severity": severity,
        "raw_points": raw_points,
        "confidence": confidence,
        "confidence_multiplier": multiplier,
        "factors": applied,
        "uncertainty": uncertainty,
        "reasoning": reasoning,
        "thresholds": thresholds.as_dict(),
    }
