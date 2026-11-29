"""Shared helpers for reading a role's identity-based permissions.

Statements are collected from inline policies and attached managed policies.
Permissions boundaries are kept separate: a boundary caps permissions but
never grants them, so it is analyzed by config_changes.py instead.
"""

from __future__ import annotations

from dataclasses import dataclass

from common.arn import YES, action_covers, has_wildcard, service_of_action
from common.policy import canonical_json

SENSITIVE_SERVICES = {
    "iam",
    "sts",
    "kms",
    "organizations",
    "secretsmanager",
    "ssm",
    "sso",
    "identitystore",
    "account",
    "cloudtrail",
    "config",
    "guardduty",
    "securityhub",
}

# A conservative list of actions commonly used for privilege escalation.
ESCALATION_ACTIONS = (
    "iam:PassRole",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:AttachGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:PutGroupPolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:UpdateAssumeRolePolicy",
    "iam:AddUserToGroup",
    "iam:DeleteRolePermissionsBoundary",
    "sts:AssumeRole",
    "lambda:UpdateFunctionCode",
    "lambda:CreateFunction",
    "ec2:RunInstances",
    "cloudformation:CreateStack",
    "glue:CreateDevEndpoint",
    "ssm:SendCommand",
)

WRITE_VERBS = (
    "put", "delete", "create", "update", "attach", "detach", "modify", "terminate", "remove",
    "set", "add", "replace", "restore", "disable", "enable", "run", "start", "stop", "write",
    "upload", "copy", "tag", "untag", "revoke", "authorize", "reboot", "reset", "change",
    "associate", "disassociate", "invoke", "pass", "send", "publish", "import", "execute",
)


@dataclass(frozen=True)
class Grant:
    """One normalized statement with the policy it came from."""

    effect: str
    actions: tuple
    not_actions: tuple
    resources: tuple
    not_resources: tuple
    condition: str
    source: str

    @property
    def has_condition(self) -> bool:
        return bool(self.condition)

    def key(self) -> str:
        return canonical_json(
            [self.effect, self.actions, self.not_actions, self.resources, self.not_resources, self.condition]
        )


def statements_from_document(document: dict | None, source: str) -> list[Grant]:
    grants = []
    for statement in (document or {}).get("Statement", []):
        condition = statement.get("Condition")
        grants.append(
            Grant(
                effect=statement["Effect"],
                actions=tuple(statement.get("Action", [])),
                not_actions=tuple(statement.get("NotAction", [])),
                resources=tuple(statement.get("Resource", [])),
                not_resources=tuple(statement.get("NotResource", [])),
                condition=canonical_json(condition) if condition else "",
                source=source,
            )
        )
    return grants


def role_statements(role: dict) -> list[Grant]:
    grants: list[Grant] = []
    for policy in role.get("inline_policies", []):
        grants.extend(statements_from_document(policy.get("document"), f"inline:{policy['policy_name']}"))
    for policy in role.get("attached_managed_policies", []):
        grants.extend(statements_from_document(policy.get("document"), f"managed:{policy['policy_name']}"))
    return grants


def role_policy_gaps(role: dict, collection_errors: list[dict] | None = None) -> list[str]:
    """Human-readable list of policy data that was not available for this role."""
    gaps = []
    for policy in role.get("inline_policies", []):
        if policy.get("document_status") != "ok":
            gaps.append(f"Inline policy '{policy['policy_name']}' document is {policy.get('document_status')}.")
    for policy in role.get("attached_managed_policies", []):
        if policy.get("document_status") != "ok":
            gaps.append(f"Managed policy '{policy['policy_name']}' document is {policy.get('document_status')}.")
    for error in collection_errors or []:
        if error.get("role_name") == role.get("role_name") and error.get("operation") in (
            "GetRole",
            "ListAttachedRolePolicies",
            "ListRolePolicies",
        ):
            gaps.append(f"{error['operation']} failed ({error['error_code']}).")
    return sorted(set(gaps))


def is_sensitive(action: str) -> bool:
    return action == "*" or service_of_action(action) in SENSITIVE_SERVICES


def escalation_actions_covered(action: str) -> list[str]:
    """Escalation actions that ACTION provably includes (literal match or wildcard)."""
    return [esc for esc in ESCALATION_ACTIONS if action_covers(action, esc) == YES]


def is_write_action(action: str) -> bool:
    if action == "*":
        return True
    name = action.split(":", 1)[1].lower() if ":" in action else action.lower()
    if name == "*":
        return True
    if not has_wildcard(name):
        return name.startswith(WRITE_VERBS)
    prefix = name.split("*", 1)[0].split("?", 1)[0]
    if prefix == "":
        return True
    return any(prefix.startswith(verb) or verb.startswith(prefix) for verb in WRITE_VERBS)


def is_delete_action(action: str) -> bool:
    if action == "*":
        return True
    name = action.split(":", 1)[1].lower() if ":" in action else action.lower()
    if not has_wildcard(name):
        return name.startswith(("delete", "terminate", "destroy", "purge"))
    prefix = name.split("*", 1)[0].split("?", 1)[0]
    return prefix == "" or any(v.startswith(prefix) or prefix.startswith(v) for v in ("delete", "terminate"))


def is_privileged_role(role: dict) -> bool:
    """Role has full admin or any provable privilege-escalation action (ignoring conditions)."""
    grants = role_statements(role)
    if grants_full_admin(grants):
        return True
    return any(
        escalation_actions_covered(action) for g in grants if g.effect == "Allow" for action in g.actions
    )


def grants_full_admin(grants: list[Grant]) -> bool:
    return any(
        g.effect == "Allow" and "*" in g.actions and "*" in g.resources and not g.has_condition for g in grants
    )


def permission_factors(actions: list[str], resources: list[str]) -> list[dict]:
    """Content-based risk factors for a set of allowed actions and resources."""
    factors = []
    wildcard_actions = [a for a in actions if has_wildcard(a)]
    if "*" in actions and "*" in resources:
        factors.append({"id": "full_admin_grant", "detail": "Action '*' on Resource '*' is allowed."})
    if wildcard_actions:
        factors.append({"id": "wildcard_action", "detail": f"Wildcard actions: {', '.join(sorted(wildcard_actions)[:8])}."})
    if "*" in resources:
        factors.append({"id": "wildcard_resource", "detail": "At least one statement applies to Resource '*'."})
    sensitive = sorted({a for a in actions if is_sensitive(a)})
    if sensitive:
        factors.append({"id": "sensitive_service", "detail": f"Sensitive actions: {', '.join(sensitive[:8])}."})
    escalation = sorted({esc for a in actions for esc in escalation_actions_covered(a)})
    if escalation:
        factors.append(
            {"id": "privilege_escalation_action", "detail": f"Includes: {', '.join(escalation[:8])}."}
        )
    writes = sorted({a for a in actions if is_write_action(a)})
    if writes:
        factors.append({"id": "write_or_delete_access", "detail": f"Write-capable actions: {', '.join(writes[:8])}."})
    deletes = sorted({a for a in actions if is_delete_action(a)})
    if deletes:
        factors.append({"id": "delete_access", "detail": f"Delete-capable actions: {', '.join(deletes[:8])}."})
    return factors


def document_actions_resources(document: dict | None) -> tuple[list[str], list[str], bool]:
    """Allowed actions/resources of one document, plus whether NotAction/NotResource appears."""
    actions, resources, uses_not = set(), set(), False
    for grant in statements_from_document(document, "doc"):
        if grant.effect != "Allow":
            continue
        actions.update(grant.actions)
        resources.update(grant.resources)
        if grant.not_actions or grant.not_resources:
            uses_not = True
    return sorted(actions), sorted(resources), uses_not
