"""IAM role inventory collection.

Flow per account:
  1. sts:GetCallerIdentity -> account ID and partition.
  2. iam:ListRoles (paginated) -> role list.
  3. Per role: iam:GetRole (trust policy, boundary, last used, tags,
     max session duration), managed and inline policy collection.

A failure of ListRoles is fatal because no meaningful snapshot can be built.
Per-role failures are recorded in collection_errors and the snapshot is
marked 'partial' instead of being silently treated as complete.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError

from collector import aws_client
from collector.policies import PolicyCollector
from collector.trust_policies import extract_trust_policy

logger = logging.getLogger(__name__)


def _iso(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return str(value)


def _last_used(detail: dict | None) -> dict:
    if detail is None:
        return {"status": "unavailable", "last_used_date": None, "region": None}
    info = detail.get("RoleLastUsed")
    if info is None:
        return {"status": "unavailable", "last_used_date": None, "region": None}
    if not info.get("LastUsedDate"):
        return {"status": "not_used_in_tracking_period", "last_used_date": None, "region": None}
    return {"status": "used", "last_used_date": _iso(info["LastUsedDate"]), "region": info.get("Region")}


def _tags(detail: dict | None, summary: dict) -> list[dict]:
    source = (detail or {}).get("Tags", summary.get("Tags", [])) or []
    return sorted(({"key": t["Key"], "value": t.get("Value", "")} for t in source), key=lambda t: t["key"])


def get_caller_identity(session, max_attempts: int) -> dict:
    sts = aws_client.client(session, "sts", max_attempts)
    try:
        identity = sts.get_caller_identity()
    except Exception as exc:  # translated below; never swallowed
        raise aws_client.translate_fatal(exc, "GetCallerIdentity") from exc
    arn = identity.get("Arn", "")
    partition = arn.split(":")[1] if arn.startswith("arn:") else "aws"
    return {"account_id": identity.get("Account"), "arn": arn, "partition": partition}


def list_roles(iam) -> list[dict]:
    roles = []
    try:
        paginator = iam.get_paginator("list_roles")
        for page in paginator.paginate():
            roles.extend(page.get("Roles", []))
    except Exception as exc:
        raise aws_client.translate_fatal(exc, "ListRoles") from exc
    return roles


def collect_role(iam, policies: PolicyCollector, summary: dict, errors: list) -> dict:
    role_name = summary["RoleName"]
    detail = None
    try:
        detail = iam.get_role(RoleName=role_name)["Role"]
    except (ClientError, BotoCoreError) as exc:
        errors.append(aws_client.collection_error("GetRole", exc, role_name))

    source = detail or summary
    if detail is not None:
        trust_policy, trust_status = extract_trust_policy(detail, errors)
    elif summary.get("AssumeRolePolicyDocument") is not None:
        # ListRoles also returns the trust policy, so it can still be recorded.
        trust_policy, trust_status = extract_trust_policy(summary, errors)
    else:
        trust_policy, trust_status = None, "not_collected"

    attached = policies.attached_policies(role_name)
    inline = policies.inline_policies(role_name)
    boundary = policies.permissions_boundary(source.get("PermissionsBoundary"), role_name)

    return {
        "role_name": role_name,
        "role_id": source.get("RoleId"),
        "arn": source["Arn"],
        "path": source.get("Path", "/"),
        "create_date": _iso(source.get("CreateDate")),
        "description": source.get("Description") or None,
        "max_session_duration": source.get("MaxSessionDuration"),
        "trust_policy": trust_policy,
        "trust_policy_status": trust_status,
        # None (list call failed) is stored as [] with the error recorded; the
        # snapshot status becomes 'partial' so analysis treats it as incomplete.
        "attached_managed_policies": attached or [],
        "inline_policies": inline or [],
        "permissions_boundary": boundary,
        "last_used": _last_used(detail),
        "tags": _tags(detail, summary),
    }


def collect_iam_inventory(session, max_attempts: int = 5, region: str | None = None) -> dict:
    """Collect all IAM roles for the account behind the session's credentials."""
    identity = get_caller_identity(session, max_attempts)
    iam = aws_client.client(session, "iam", max_attempts)
    errors: list[dict] = []
    policies = PolicyCollector(iam, errors)

    summaries = list_roles(iam)
    logger.info("Found %d roles in account %s", len(summaries), identity["account_id"])

    roles = []
    seen = set()
    for summary in sorted(summaries, key=lambda r: r["RoleName"]):
        if summary["Arn"] in seen:
            continue
        seen.add(summary["Arn"])
        roles.append(collect_role(iam, policies, summary, errors))

    return {
        "account_id": identity["account_id"],
        "partition": identity["partition"],
        "aws_region": region,
        "roles": roles,
        "collection_errors": errors,
        "status": "partial" if errors else "complete",
    }
