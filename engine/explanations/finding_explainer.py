"""Generate a human-readable explanation for every finding.

Explanations describe what changed and why it *may* matter. They never claim
that a role was compromised or that a vulnerability was confirmed: a policy
change is evidence of a configuration difference, not of malicious activity.
"""

from __future__ import annotations


def _join(items, limit: int = 6) -> str:
    items = [str(i) for i in items]
    if not items:
        return "none"
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


TEMPLATES = {
    "action_expansion": {
        "title": "Potential IAM privilege expansion",
        "description": "The role is allowed IAM actions that it was not allowed in the baseline snapshot.",
        "why": "Each additional action widens what anyone holding this role's credentials can do. Unneeded permissions increase the impact of a credential leak or a compromised workload.",
        "impact": "If the new permissions are unnecessary and the role is misused, an attacker could perform the newly allowed operations on the resources listed in the evidence.",
        "steps": [
            "Identify who changed the policy and when (CloudTrail events such as PutRolePolicy, AttachRolePolicy, CreatePolicyVersion).",
            "Confirm the business requirement for each newly allowed action with the role owner.",
            "Check whether the role has used the new actions (IAM Access Advisor / last-accessed data).",
        ],
        "remediation": "Verify the business requirement and restrict the policy to the minimum required actions and resources. Replace wildcard actions with explicit action lists where possible.",
    },
    "resource_expansion": {
        "title": "Potential resource scope expansion",
        "description": "Actions the role already had now apply to a broader or additional set of resources.",
        "why": "Broadening the Resource element lets existing permissions reach data or infrastructure that was previously out of scope.",
        "impact": "If the role is misused, the same actions could affect every resource matched by the new patterns, not only the originally intended ones.",
        "steps": [
            "Compare the previous and current Resource values in the evidence.",
            "Determine whether the broader scope is required, for example by a new bucket prefix or table.",
            "Review CloudTrail data events for access to resources outside the previous scope.",
        ],
        "remediation": "Scope the Resource element back to the specific ARNs or prefixes the workload needs. Avoid Resource '*' for data-plane actions.",
    },
    "permission_condition_removed": {
        "title": "Condition removed from an Allow statement",
        "description": "An Allow statement kept its actions and resources but lost the Condition that limited when it applies.",
        "why": "Conditions such as source VPC, source IP, required tags or MFA often enforce important guardrails. Removing them makes the permission apply in more situations.",
        "impact": "The permission can now be used from contexts that were previously blocked, for example from outside the expected network.",
        "steps": [
            "Review the removed condition in the evidence.",
            "Ask the policy owner why the condition was removed.",
        ],
        "remediation": "Restore the condition, or replace it with an equivalent control, unless removal was intentional and reviewed.",
    },
    "trust_policy_change": {
        "title": "Role trust policy changed",
        "description": "The set of principals allowed to assume this role, or the conditions on them, changed.",
        "why": "The trust policy controls who can obtain credentials for the role. Adding principals or weakening conditions can open new paths to the role's permissions.",
        "impact": "A newly trusted or less-restricted principal may be able to assume the role and use all of its permissions. Exposure depends on who controls that principal and whether it has sts:AssumeRole permission.",
        "steps": [
            "Identify the new or changed principal and confirm who owns it (for example, which organization owns an external account).",
            "Check CloudTrail for UpdateAssumeRolePolicy and for AssumeRole calls by the new principal.",
            "Confirm required conditions (sts:ExternalId, aws:SourceAccount, aws:PrincipalOrgID, OIDC 'sub') are present.",
        ],
        "remediation": "Limit the trust policy to the specific principals that need access and add conditions such as sts:ExternalId for third parties, aws:SourceAccount/aws:SourceArn for services, and 'sub' restrictions for OIDC providers.",
    },
    "permissions_boundary_change": {
        "title": "Permissions boundary changed",
        "description": "The permissions boundary that caps the role's maximum permissions changed.",
        "why": "A permissions boundary limits what identity policies can grant. Removing or replacing it can allow previously capped permissions to take effect.",
        "impact": "Permissions in attached or inline policies that the boundary blocked may now be effective.",
        "steps": [
            "Check who removed or replaced the boundary (PutRolePermissionsBoundary / DeleteRolePermissionsBoundary in CloudTrail).",
            "Compare the role's identity policies with the old boundary to see what is no longer capped.",
        ],
        "remediation": "Restore the expected boundary or document why the role no longer needs one. Use SCPs or boundary requirements to prevent unreviewed removal.",
    },
    "role_created": {
        "title": "New IAM role created",
        "description": "A role exists in the current snapshot that was not in the baseline.",
        "why": "New roles are expected during normal operations, but roles with broad permissions or external trust deserve review.",
        "impact": "The role's permissions are available to every principal it trusts.",
        "steps": [
            "Confirm the role was created by an approved process (infrastructure-as-code pipeline, change ticket).",
            "Review its trust policy and permissions summarized in the evidence.",
        ],
        "remediation": "Remove the role if it is not needed; otherwise ensure it follows least privilege and has an owner tag.",
    },
    "role_deleted": {
        "title": "IAM role deleted",
        "description": "A role in the baseline snapshot no longer exists.",
        "why": "Deletion removes access and usually reduces risk, but unexpected deletions can indicate unauthorized changes or break workloads.",
        "impact": "Workloads that relied on the role may fail. No new access is granted by this change.",
        "steps": ["Confirm the deletion was intentional."],
        "remediation": "No security remediation is needed if the deletion was planned.",
    },
    "managed_policy_attached": {
        "title": "Managed policy attached",
        "description": "A managed policy was attached to the role.",
        "why": "Attaching a policy adds every permission it grants. AWS-managed policies are often broader than a workload needs.",
        "impact": "The role gains the permissions summarized in the evidence.",
        "steps": [
            "Confirm the attachment was approved.",
            "Review the policy document and compare it with the role's actual needs.",
        ],
        "remediation": "Detach the policy if it is not required, or replace it with a scoped customer-managed policy.",
    },
    "managed_policy_detached": {
        "title": "Managed policy detached",
        "description": "A managed policy is no longer attached to the role.",
        "why": "Detaching a policy removes permissions, which normally reduces risk.",
        "impact": "The role loses the permissions of the detached policy.",
        "steps": ["Confirm the change was intentional and that the workload still functions."],
        "remediation": "No security remediation is needed if the change was planned.",
    },
    "managed_policy_version_changed": {
        "title": "Managed policy version changed",
        "description": "An attached managed policy has a different default version or document.",
        "why": "Changing a managed policy's default version changes permissions for every role that uses it.",
        "impact": "See related action and resource expansion findings for the permission-level effect.",
        "steps": [
            "Check CloudTrail for CreatePolicyVersion / SetDefaultPolicyVersion.",
            "Review other roles that share this policy.",
        ],
        "remediation": "Revert to the previous version if the change was not approved, and restrict who can create policy versions.",
    },
    "inline_policy_added": {
        "title": "Inline policy added",
        "description": "A new inline policy was added to the role.",
        "why": "Inline policies are embedded in the role and are easy to overlook in reviews.",
        "impact": "The role gains the permissions summarized in the evidence.",
        "steps": ["Confirm who added the policy (PutRolePolicy in CloudTrail) and why."],
        "remediation": "Prefer reviewed managed policies; remove the inline policy if it is not needed.",
    },
    "inline_policy_removed": {
        "title": "Inline policy removed",
        "description": "An inline policy was removed from the role.",
        "why": "Removing a policy reduces permissions, unless the policy contained Deny statements.",
        "impact": "The role loses the permissions of the removed policy.",
        "steps": ["Confirm the removal was intentional; check whether it contained Deny guardrails."],
        "remediation": "No security remediation is needed if the change was planned.",
    },
    "inline_policy_modified": {
        "title": "Inline policy modified",
        "description": "An inline policy's document changed.",
        "why": "Edits to inline policies can add or remove permissions.",
        "impact": "See related action and resource expansion findings for the permission-level effect.",
        "steps": ["Review the before and after documents in the details view."],
        "remediation": "Revert unapproved edits and route policy changes through code review.",
    },
    "max_session_duration_change": {
        "title": "Maximum session duration changed",
        "description": "The maximum lifetime of credentials issued for this role changed.",
        "why": "Longer sessions keep stolen temporary credentials valid for longer.",
        "impact": "Leaked session credentials would remain usable for up to the new duration.",
        "steps": ["Confirm the longer duration is required by the workload."],
        "remediation": "Use the shortest session duration that the workload tolerates.",
    },
    "role_metadata_change": {
        "title": "Role metadata changed",
        "description": "Only descriptive metadata (description, tags or path) changed.",
        "why": "This is a configuration difference, not a permission change. Tags matter only if policies use attribute-based access control.",
        "impact": "No change to granted permissions was detected.",
        "steps": ["If your policies use aws:PrincipalTag or aws:ResourceTag conditions, review the tag changes."],
        "remediation": "No remediation is needed unless tags drive access decisions.",
    },
    "analysis_gap": {
        "title": "Analysis incomplete for this role",
        "description": "Some of the role's configuration could not be collected, so the analysis is incomplete.",
        "why": "Missing data can hide risky configuration. An access-denied error is not evidence that no risk exists.",
        "impact": "Changes in the missing policies or trust policy would not be reported.",
        "steps": [
            "Review the snapshot's collection errors to see which API calls failed.",
            "Grant the missing read-only permissions listed in the README and collect a new snapshot.",
        ],
        "remediation": "Grant the read-only IAM permissions documented in the README and re-run collection.",
    },
    "posture_risk": {
        "title": "Potentially risky role configuration",
        "description": "The role's current configuration matches a rule for commonly risky IAM setups.",
        "why": "This configuration is frequently over-permissive. It can still be intentional, for example for a break-glass administrator role.",
        "impact": "If the role is misused, the broad permissions or trust described in the evidence could be abused.",
        "steps": [
            "Confirm the role has an owner and a documented purpose.",
            "Check recent use of the role in CloudTrail and IAM last-accessed data.",
        ],
        "remediation": "Reduce the permissions or trust to what the workload needs, or document an approved exception.",
    },
}

POSTURE_REMEDIATION = {
    "full_admin": "Replace Action '*' / Resource '*' with scoped permissions, or restrict who can assume this administrator role (MFA, named principals).",
    "public_trust": "Remove Principal '*' or add constraining conditions such as aws:PrincipalOrgID, aws:PrincipalArn or sts:ExternalId.",
    "constrained_wildcard_trust": "Confirm the conditions restrict trust to the intended organization or accounts; prefer explicit principals.",
    "unconditioned_cross_account_trust": "Add sts:ExternalId for third parties or aws:PrincipalOrgID / aws:PrincipalArn conditions for internal accounts.",
    "oidc_without_subject": "Add a StringEquals condition on the provider's ':sub' claim (for GitHub: repo:<org>/<repo>:ref:refs/heads/<branch>).",
    "passrole_any_resource": "Limit iam:PassRole to specific role ARNs and add an iam:PassedToService condition.",
    "not_action_allow": "Replace Allow + NotAction with an explicit list of allowed actions.",
}


def _what_changed(finding: dict) -> str:
    ftype = finding["finding_type"]
    ev = finding.get("evidence", {})
    role = finding["role_name"]
    if ftype == "action_expansion":
        new = [e["action"] for e in ev.get("new_actions", [])]
        review = [e["action"] for e in ev.get("actions_requiring_review", [])]
        prev = (finding.get("previous_state") or {}).get("allowed_actions", [])
        parts = []
        if new:
            parts.append(f"The previous policies allowed {_join(prev)}; the current policies also allow {_join(new)}.")
        if review:
            parts.append(f"Wildcard actions {_join(review)} may grant additional permissions and need review.")
        if ev.get("removed_deny_restrictions"):
            removed = [a for r in ev["removed_deny_restrictions"] for a in r.get("no_longer_denied", [])]
            parts.append(f"Deny statements were removed; no longer explicitly denied: {_join(removed)}.")
        if ev.get("new_not_action_statements"):
            parts.append("A new Allow statement uses NotAction.")
        if ev.get("new_actions_offset_by_deny") and not parts:
            parts.append("New actions were allowed but appear to be blocked by an existing unconditional Deny.")
        return " ".join(parts) or f"Allowed actions for {role} changed."
    if ftype == "resource_expansion":
        lines = []
        for e in ev.get("expansions", [])[:6]:
            lines.append(
                f"{_join(e['actions'], 4)} now applies to {e['resource']} ({e['kind'].replace('_', ' ')}; previously {_join(e['previous_resources'], 3)})."
            )
        if ev.get("new_not_resource_statements"):
            lines.append("A new Allow statement uses NotResource.")
        return " ".join(lines) or "Resource scope changed."
    if ftype == "permission_condition_removed":
        items = ev.get("removed_conditions", [])
        return " ".join(
            f"Allow {_join(i['actions'], 4)} on {_join(i['resources'], 3)} no longer has its Condition." for i in items[:4]
        )
    if ftype == "trust_policy_change":
        change = ev.get("change")
        if change == "principal_added":
            return f"{ev.get('principal_type')} principal {ev.get('principal')} was added to the trust policy ({ev.get('principal_kind', '').replace('_', ' ')})."
        if change == "conditions_changed":
            bits = []
            if ev.get("removed_condition_keys"):
                bits.append(f"removed condition keys {_join(ev['removed_condition_keys'])}")
            for item in ev.get("broadened_conditions", []) + ev.get("wildcard_conditions", []) + ev.get("changed_conditions", []):
                bits.append(f"{item['key']} changed from {_join(item['before'], 3)} to {_join(item['after'], 3)}")
            if ev.get("became_unconditioned"):
                bits.append("a statement now trusts the principal without conditions")
            return f"For principal {ev.get('principal')}: " + "; ".join(bits) + "."
        if change == "principals_removed":
            return "Removed principals: " + _join(f"{p['principal_type']}:{p['principal']}" for p in ev.get("removed_principals", [])) + "."
        if change == "not_principal_added":
            return "An Allow statement with NotPrincipal was added to the trust policy."
    if ftype == "permissions_boundary_change":
        change = ev.get("change", "")
        if change == "boundary_removed":
            return f"Permissions boundary {ev.get('policy_arn')} was removed."
        if change == "boundary_added":
            return f"Permissions boundary {ev.get('policy_arn')} was added."
        return f"Permissions boundary changed from {ev.get('previous_policy_arn')} to {ev.get('current_policy_arn')}."
    if ftype in ("managed_policy_attached", "managed_policy_detached"):
        verb = "attached to" if ftype.endswith("attached") else "detached from"
        return f"Managed policy {ev.get('policy_arn')} was {verb} {role}."
    if ftype == "managed_policy_version_changed":
        return (
            f"{ev.get('policy_name')} default version changed from "
            f"{(finding.get('previous_state') or {}).get('default_version_id')} to {(finding.get('current_state') or {}).get('default_version_id')}."
        )
    if ftype.startswith("inline_policy_"):
        verb = ftype.split("_")[-1]
        return f"Inline policy {ev.get('policy_name')} was {verb}."
    if ftype == "max_session_duration_change":
        return f"Maximum session duration changed from {ev.get('before_hours')}h to {ev.get('after_hours')}h."
    if ftype == "role_metadata_change":
        return f"Changed fields: {_join(ev.get('changed_fields', []))}."
    if ftype == "role_created":
        return f"Role {role} was created."
    if ftype == "role_deleted":
        return f"Role {role} was deleted."
    if ftype == "analysis_gap":
        return "Configuration data is missing: " + _join(ev.get("baseline_gaps", []) + ev.get("current_gaps", []), 4)
    if ftype == "posture_risk":
        return f"{ev.get('rule')} (current configuration, not a change)."
    return "Configuration changed."


def _evidence_summary(finding: dict) -> list[str]:
    ev = finding.get("evidence", {})
    lines: list[str] = []
    for e in ev.get("new_actions", [])[:8]:
        lines.append(f"New action {e['action']} via {_join(e['granted_by'], 3)} on {_join(e['resources'], 3)}.")
    for e in ev.get("actions_requiring_review", [])[:5]:
        lines.append(f"Wildcard action {e['action']} could not be compared precisely with the baseline.")
    for e in ev.get("new_actions_offset_by_deny", [])[:5]:
        lines.append(f"{e['action']} is newly allowed but blocked by an unconditional Deny (not scored).")
    for e in ev.get("expansions", [])[:8]:
        lines.append(f"{e['resource']} [{e['kind']}] for {_join(e['actions'], 4)} via {_join(e['granted_by'], 2)}.")
    for line in ev.get("observations", []):
        lines.append(line)
    if ev.get("policy_grants"):
        grants = ev["policy_grants"]
        lines.append(f"Policy allows {_join(grants.get('allowed_actions', []), 6)} on {_join(grants.get('resources', []), 3)}.")
    if ev.get("added_deny_actions"):
        lines.append(f"New Deny actions (not an expansion): {_join(ev['added_deny_actions'])}.")
    for gap in ev.get("baseline_gaps", []) + ev.get("current_gaps", []):
        lines.append(f"Data gap: {gap}")
    for factor in finding.get("risk", {}).get("factors", []):
        lines.append(f"Risk factor - {factor['label']}: {factor['detail']}")
    return lines


def explain_finding(finding: dict) -> dict:
    """Build the explanation object for a scored finding."""
    ftype = finding["finding_type"]
    template = TEMPLATES[ftype]
    risk = finding.get("risk", {})
    classification = finding.get("classification")

    title = template["title"]
    description = template["description"]
    remediation = template["remediation"]
    if ftype == "posture_risk":
        rule_id = finding.get("evidence", {}).get("rule_id")
        title = finding.get("evidence", {}).get("rule", title)
        remediation = POSTURE_REMEDIATION.get(rule_id, remediation)
    if ftype == "trust_policy_change":
        ev = finding.get("evidence", {})
        kind_titles = {
            "wildcard": "Wildcard principal added to trust policy",
            "cross_account": "New cross-account principal trusted",
            "same_account": "New same-account principal trusted",
            "service": "New AWS service trusted",
            "federated_oidc": "New OIDC identity provider trusted",
            "federated_saml": "New SAML identity provider trusted",
        }
        if ev.get("change") == "principal_added":
            title = kind_titles.get(ev.get("principal_kind"), "New principal trusted")
        elif ev.get("change") == "conditions_changed":
            title = "Trust policy condition weakened" if classification == "potential_trust_exposure" else "Trust policy condition changed"
        elif ev.get("change") == "not_principal_added":
            title = "NotPrincipal added to trust policy"
    if ftype == "trust_policy_change" and classification == "permission_reduction":
        title = "Principals removed from trust policy"
        description = "Fewer principals can assume this role than in the baseline."
        remediation = "No security remediation is needed if the change was planned."
    if ftype == "action_expansion" and classification == "restrictive_control_removed":
        title = "Deny guardrail removed"
    if ftype == "permissions_boundary_change" and classification == "restrictive_control_removed":
        title = "Permissions boundary removed"
    if ftype == "permissions_boundary_change" and classification == "permission_reduction":
        title = "Permissions boundary added"
        remediation = "No remediation is needed; a boundary reduces maximum permissions."
    if ftype == "max_session_duration_change" and classification == "permission_reduction":
        title = "Maximum session duration reduced"

    limitations = []
    if finding.get("analysis_method") == "heuristic":
        limitations.append("This result relies on heuristic wildcard, ARN or condition reasoning.")
    else:
        limitations.append("This result is a deterministic comparison of normalized snapshot data.")
    limitations.extend(risk.get("uncertainty", []))
    limitations.append(
        "The tool does not evaluate effective permissions (SCPs, resource policies, session policies, "
        "permissions boundaries and conditions together) and does not prove that a role was compromised or misused."
    )
    if finding.get("source") == "demo":
        limitations.insert(0, "DEMO DATA: this finding was generated from synthetic snapshots.")

    severity = risk.get("severity", finding.get("severity", "informational"))
    if classification in ("permission_reduction", "configuration_change") and severity in ("informational", "low"):
        why = template["why"] + " This is recorded as a configuration difference, not a security issue."
    else:
        why = template["why"]

    return {
        "title": title,
        "description": description,
        "what_changed": _what_changed(finding),
        "why_it_matters": why,
        "evidence_summary": _evidence_summary(finding),
        "potential_impact": template["impact"],
        "investigation_steps": list(template["steps"]),
        "remediation": remediation,
        "confidence_limitations": " ".join(limitations),
    }
