"""Trust policy (AssumeRolePolicyDocument) drift detection.

The trust policy decides *who* can obtain credentials for a role. This
module compares, per principal, the baseline and current trust policies:

* Newly trusted principals: AWS accounts, IAM roles/users, AWS services,
  federated (SAML/OIDC) providers, and wildcard principals.
* Removed principals (reported as a permission reduction).
* For principals trusted in both snapshots, conditions that were removed
  or broadened: sts:ExternalId, aws:SourceAccount, aws:SourceArn,
  aws:PrincipalOrgID, MFA keys, OIDC 'sub'/'aud' keys, and others.

A broad trust policy is not the same as an exploitable attack path. A
wildcard principal limited by aws:PrincipalOrgID, or a cross-account trust
protected by an external ID, is scored lower than an unconditioned one, and
explanations say what additional facts would be needed to confirm exposure
(for example, whether the trusted account is controlled by a third party and
whether its principals have sts:AssumeRole permission).
"""

from __future__ import annotations

import re

from common.arn import account_from_principal
from common.policy import iter_statements

# Condition keys (lower-case) that constrain who can assume a role.
CONSTRAINING_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "sts:externalid",
    "aws:sourceip",
    "aws:sourcevpce",
    "aws:sourcevpc",
}
MFA_KEYS = {"aws:multifactorauthpresent", "aws:multifactorauthage"}
EXTERNAL_ID_KEY = "sts:externalid"


def _canonical_principal(ptype: str, value: str) -> str:
    """A bare account ID and its root ARN mean the same principal."""
    if ptype == "AWS" and re.fullmatch(r"[0-9]{12}", value):
        return f"arn:aws:iam::{value}:root"
    return value


def _principal_entries(document: dict | None) -> dict[tuple[str, str], list[dict]]:
    """Map (principal_type, value) -> list of conditions from Allow statements."""
    entries: dict[tuple[str, str], list[dict]] = {}
    for statement in iter_statements(document, "Allow"):
        principal = statement.get("Principal")
        if principal is None:
            continue
        condition = statement.get("Condition", {})
        if principal == "*":
            pairs = [("AWS", "*")]
        else:
            pairs = [(ptype, _canonical_principal(ptype, value)) for ptype, values in principal.items() for value in values]
        for pair in pairs:
            entries.setdefault(pair, []).append(condition)
    return entries


def _flatten(conditions: list[dict]) -> dict[str, dict]:
    """Merge condition blocks into {key_lower: {"operators": set, "values": set, "key": original}}."""
    flat: dict[str, dict] = {}
    for condition in conditions:
        for operator, block in condition.items():
            for key, values in block.items():
                item = flat.setdefault(key.lower(), {"key": key, "operators": set(), "values": set()})
                item["operators"].add(operator)
                item["values"].update(values)
    return flat


def _has_constraint(conditions: list[dict]) -> bool:
    flat = _flatten(conditions)
    return any(key in CONSTRAINING_KEYS or key.endswith(":sub") for key in flat)


def _is_unconditioned(conditions: list[dict]) -> bool:
    # The principal is trusted unconditionally if ANY statement trusting it has no condition.
    return any(not c for c in conditions)


def _principal_kind(ptype: str, value: str, own_account: str | None) -> str:
    if ptype == "AWS":
        if value == "*":
            return "wildcard"
        account = account_from_principal(value)
        if account is None:
            return "unresolved_aws_principal"
        if own_account and account == own_account:
            return "same_account"
        if own_account is None:
            return "unknown_account"
        return "cross_account"
    if ptype == "Service":
        return "service"
    if ptype == "Federated":
        return "federated_saml" if ":saml-provider/" in value else "federated_oidc"
    return "canonical_user"


def _added_principal_draft(ptype, value, conditions, own_account, role) -> dict:
    kind = _principal_kind(ptype, value, own_account)
    unconditioned = _is_unconditioned(conditions)
    flat = _flatten(conditions)
    factors: list[dict] = []
    observations: list[str] = []
    uncertainty: list[str] = []
    classification = "potential_trust_exposure"
    confidence = "high"

    if kind == "wildcard":
        if unconditioned or not _has_constraint(conditions):
            factors += [
                {"id": "public_trust_principal", "detail": "Principal '*' with no constraining condition."},
                {"id": "cross_account_trust", "detail": "Principals from any AWS account match '*'."},
            ]
            if unconditioned:
                factors.append({"id": "no_trust_conditions", "detail": "The statement has no Condition block."})
            observations.append(
                "Any AWS principal that has sts:AssumeRole permission in its own account can attempt to assume this role."
            )
        else:
            factors.append(
                {"id": "constrained_wildcard_trust", "detail": f"Constrained by: {', '.join(sorted(i['key'] for i in flat.values()))}."}
            )
            observations.append(
                "The wildcard principal is limited by conditions; exposure depends on the scope of those conditions "
                "(for example, every account in the organization)."
            )
            confidence = "medium"
            uncertainty.append("Condition values were not evaluated against your organization structure.")
    elif kind == "cross_account":
        account = account_from_principal(value)
        factors.append({"id": "cross_account_trust", "detail": f"Account {account} is not the role's account ({own_account})."})
        if unconditioned:
            factors.append({"id": "no_trust_conditions", "detail": "No ExternalId, source or organization condition."})
            observations.append(
                f"Principals in account {account} can assume the role without an external ID or other condition. "
                "Whether this is exploitable depends on who controls that account."
            )
        elif EXTERNAL_ID_KEY in flat:
            observations.append(f"Trust for account {account} requires an external ID, which mitigates the confused-deputy problem.")
    elif kind == "same_account":
        factors.append({"id": "same_account_principal_trust", "detail": f"{value} is in the same account."})
        classification = "configuration_change"
        observations.append("A principal in the same account can now assume the role, subject to its own permissions.")
    elif kind == "service":
        factors.append({"id": "new_service_trust", "detail": f"Service {value} can assume the role."})
        classification = "configuration_change"
        observations.append(
            f"The AWS service {value} can now assume the role. Without aws:SourceAccount/aws:SourceArn conditions, "
            "cross-service confused-deputy protection depends on the service."
        )
    elif kind in ("federated_oidc", "federated_saml"):
        factors.append({"id": "federated_trust_change", "detail": f"Federated provider {value} added."})
        if kind == "federated_oidc" and not any(key.endswith(":sub") for key in flat):
            factors.append({"id": "oidc_subject_unrestricted", "detail": "No ':sub' condition restricts which identities qualify."})
            observations.append(
                "Without a 'sub' condition, any identity issued by this OIDC provider (for example any repository on a "
                "shared CI platform) may satisfy the trust policy."
            )
    elif kind == "unknown_account":
        factors.append({"id": "cross_account_trust", "detail": "The role's own account ID was not collected."})
        if unconditioned:
            factors.append({"id": "no_trust_conditions", "detail": "The statement has no Condition block."})
        confidence = "medium"
        uncertainty.append("The role's account ID is unknown, so same- vs cross-account trust cannot be decided.")
    else:
        factors.append({"id": "cross_account_trust", "detail": f"Principal {value} could not be mapped to an account."})
        confidence = "medium"
        uncertainty.append("The principal format could not be resolved to an account ID.")

    return {
        "finding_type": "trust_policy_change",
        "classification": classification,
        "analysis_method": "deterministic" if confidence == "high" else "heuristic",
        "role_name": role["role_name"],
        "role_arn": role.get("arn"),
        "key": f"add:{ptype}:{value}",
        "previous_state": {"principal_trusted": False},
        "current_state": {"principal_trusted": True, "principal_type": ptype, "principal": value, "conditions": conditions},
        "evidence": {
            "change": "principal_added",
            "principal_type": ptype,
            "principal": value,
            "principal_kind": kind,
            "conditions": conditions,
            "unconditioned": unconditioned,
            "observations": observations,
        },
        "factors": factors,
        "confidence": confidence,
        "uncertainty": uncertainty,
    }


def _condition_change_draft(ptype, value, base_conditions, cur_conditions, own_account, role) -> dict | None:
    base_flat = _flatten(base_conditions)
    cur_flat = _flatten(cur_conditions)
    became_unconditioned = _is_unconditioned(cur_conditions) and not _is_unconditioned(base_conditions)

    removed, broadened, changed, wildcarded = [], [], [], []
    for key, item in base_flat.items():
        if key not in cur_flat:
            removed.append(item["key"])
            continue
        now = cur_flat[key]
        new_values = now["values"] - item["values"]
        if key in MFA_KEYS and "true" in item["values"] and "true" not in now["values"]:
            removed.append(item["key"])
        elif any("*" in v or "?" in v for v in new_values):
            wildcarded.append({"key": item["key"], "before": sorted(item["values"]), "after": sorted(now["values"])})
        elif new_values and item["values"] <= now["values"]:
            broadened.append({"key": item["key"], "before": sorted(item["values"]), "after": sorted(now["values"])})
        elif new_values or item["values"] != now["values"]:
            changed.append({"key": item["key"], "before": sorted(item["values"]), "after": sorted(now["values"])})
        elif any(op.lower().startswith("stringlike") or "ifexists" in op.lower() for op in now["operators"] - item["operators"]):
            broadened.append({"key": item["key"], "before": sorted(item["operators"]), "after": sorted(now["operators"])})

    if not (removed or broadened or changed or wildcarded or became_unconditioned):
        return None

    removed_lower = {k.lower() for k in removed}
    factors: list[dict] = []
    observations: list[str] = []
    weakened = bool(removed or broadened or wildcarded or became_unconditioned)
    if weakened:
        factors.append({"id": "trust_condition_weakened", "detail": "Conditions that limited role assumption were removed or broadened."})
    if EXTERNAL_ID_KEY in removed_lower:
        factors.append({"id": "external_id_removed", "detail": "sts:ExternalId is no longer required."})
        observations.append("Without an external ID, a third party trusted by this role is exposed to the confused-deputy problem.")
    if removed_lower & MFA_KEYS:
        factors.append({"id": "mfa_requirement_removed", "detail": "MFA is no longer required to assume the role."})
        observations.append("Stolen long-term credentials for the trusted principal would no longer need an MFA code.")
    if wildcarded:
        factors.append({"id": "wildcard_condition_value", "detail": ", ".join(w["key"] for w in wildcarded)})
    if ptype == "Federated":
        factors.append({"id": "federated_trust_change", "detail": f"Conditions on federated provider {value} changed."})
        if any(k.endswith(":sub") for k in removed_lower):
            factors.append({"id": "oidc_subject_unrestricted", "detail": "The OIDC 'sub' restriction was removed."})
    kind = _principal_kind(ptype, value, own_account)
    if weakened and kind in ("cross_account", "wildcard"):
        factors.append({"id": "cross_account_trust", "detail": f"The affected principal ({value}) is outside the role's account."})
    if kind == "wildcard" and weakened and not _has_constraint(cur_conditions):
        factors.append({"id": "public_trust_principal", "detail": "The wildcard principal is no longer constrained."})
    if not weakened:
        factors.append({"id": "policy_modified", "detail": "Condition values changed without an obvious broadening."})
        observations.append("Condition values changed. Confirm the new values (account IDs, ARNs, external IDs) are expected.")

    for item in removed:
        observations.append(f"Condition key {item} was removed.")
    for item in broadened + wildcarded:
        observations.append(f"Condition key {item['key']} now accepts {', '.join(item['after'])}.")
    if became_unconditioned:
        observations.append("At least one statement now trusts this principal without any condition.")

    return {
        "finding_type": "trust_policy_change",
        "classification": "potential_trust_exposure" if weakened else "configuration_change",
        "analysis_method": "heuristic" if (wildcarded or broadened) else "deterministic",
        "role_name": role["role_name"],
        "role_arn": role.get("arn"),
        "key": f"cond:{ptype}:{value}",
        "previous_state": {"principal": value, "conditions": base_conditions},
        "current_state": {"principal": value, "conditions": cur_conditions},
        "evidence": {
            "change": "conditions_changed",
            "principal_type": ptype,
            "principal": value,
            "principal_kind": kind,
            "removed_condition_keys": removed,
            "broadened_conditions": broadened,
            "wildcard_conditions": wildcarded,
            "changed_conditions": changed,
            "became_unconditioned": became_unconditioned,
            "observations": observations,
        },
        "factors": factors,
        "confidence": "medium" if (wildcarded or broadened) else "high",
        "uncertainty": ["Condition operators and values were compared, not fully evaluated."] if (wildcarded or broadened) else [],
    }


def detect_trust_drift(baseline_role: dict, current_role: dict, account_id: str | None = None) -> list[dict]:
    if baseline_role.get("trust_policy_status") != "ok" or current_role.get("trust_policy_status") != "ok":
        # Missing trust data is surfaced as an analysis_gap finding by config_changes.py.
        return []
    base = _principal_entries(baseline_role.get("trust_policy"))
    cur = _principal_entries(current_role.get("trust_policy"))
    drafts = []

    for ptype, value in sorted(set(cur) - set(base)):
        drafts.append(_added_principal_draft(ptype, value, cur[(ptype, value)], account_id, current_role))

    for pair in sorted(set(cur) & set(base)):
        draft = _condition_change_draft(pair[0], pair[1], base[pair], cur[pair], account_id, current_role)
        if draft:
            drafts.append(draft)

    removed = sorted(set(base) - set(cur))
    if removed:
        drafts.append(
            {
                "finding_type": "trust_policy_change",
                "classification": "permission_reduction",
                "analysis_method": "deterministic",
                "role_name": current_role["role_name"],
                "role_arn": current_role.get("arn"),
                "key": "remove",
                "previous_state": {"principals": [f"{t}:{v}" for t, v in removed]},
                "current_state": {"principals": "no longer trusted"},
                "evidence": {
                    "change": "principals_removed",
                    "removed_principals": [{"principal_type": t, "principal": v} for t, v in removed],
                    "observations": ["These principals can no longer assume the role through the trust policy."],
                },
                "factors": [{"id": "permission_reduction", "detail": f"{len(removed)} principal(s) removed from the trust policy."}],
                "confidence": "high",
                "uncertainty": [],
            }
        )

    base_not = any("NotPrincipal" in s for s in iter_statements(baseline_role.get("trust_policy"), "Allow"))
    cur_not = any("NotPrincipal" in s for s in iter_statements(current_role.get("trust_policy"), "Allow"))
    if cur_not and not base_not:
        drafts.append(
            {
                "finding_type": "trust_policy_change",
                "classification": "potential_trust_exposure",
                "analysis_method": "heuristic",
                "role_name": current_role["role_name"],
                "role_arn": current_role.get("arn"),
                "key": "notprincipal",
                "previous_state": {"uses_not_principal": False},
                "current_state": {"uses_not_principal": True},
                "evidence": {
                    "change": "not_principal_added",
                    "observations": ["Allow with NotPrincipal trusts every principal except those listed."],
                },
                "factors": [
                    {"id": "public_trust_principal", "detail": "Allow + NotPrincipal trusts everyone not listed."},
                    {"id": "not_action_or_not_resource", "detail": "NotPrincipal is an exclusion-based grant."},
                ],
                "confidence": "medium",
                "uncertainty": ["NotPrincipal semantics were not fully evaluated."],
            }
        )
    return drafts


def trust_posture(role: dict, account_id: str | None) -> list[dict]:
    """Principals in a single trust policy, used by posture analysis."""
    if role.get("trust_policy_status") != "ok":
        return []
    result = []
    for (ptype, value), conditions in sorted(_principal_entries(role.get("trust_policy")).items()):
        result.append(
            {
                "principal_type": ptype,
                "principal": value,
                "kind": _principal_kind(ptype, value, account_id),
                "conditions": conditions,
                "unconditioned": _is_unconditioned(conditions),
                "constrained": _has_constraint(conditions),
                "has_external_id": EXTERNAL_ID_KEY in _flatten(conditions),
                "has_oidc_sub": any(k.endswith(":sub") for k in _flatten(conditions)),
            }
        )
    return result
