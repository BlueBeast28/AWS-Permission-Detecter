"""Managed, inline and permissions-boundary policy collection.

Managed policy documents are fetched once per ARN (GetPolicy for the default
version ID, then GetPolicyVersion) and cached for the whole collection run, so
a policy attached to many roles costs two API calls in total.
"""

from __future__ import annotations

import logging

from botocore.exceptions import BotoCoreError, ClientError

from collector.aws_client import collection_error, is_access_denied, is_not_found
from common.errors import PolicyParseError
from common.policy import normalize_policy_document

logger = logging.getLogger(__name__)


def is_aws_managed_arn(policy_arn: str) -> bool:
    """AWS managed policies live under the reserved 'aws' account in the ARN."""
    parts = policy_arn.split(":")
    return len(parts) > 4 and parts[4] == "aws"


def _status_for(exc: Exception) -> str:
    if is_access_denied(exc):
        return "access_denied"
    if is_not_found(exc):
        return "not_found"
    return "not_collected"


class PolicyCollector:
    def __init__(self, iam_client, errors: list):
        self.iam = iam_client
        self.errors = errors
        self._managed_cache: dict[str, dict] = {}

    # -- managed policies -------------------------------------------------

    def managed_policy(self, policy_arn: str, policy_name: str | None = None, role_name: str | None = None) -> dict:
        if policy_arn in self._managed_cache:
            cached = dict(self._managed_cache[policy_arn])
            if policy_name:
                cached["policy_name"] = policy_name
            return cached

        entry = {
            "policy_name": policy_name or policy_arn.rsplit("/", 1)[-1],
            "policy_arn": policy_arn,
            "is_aws_managed": is_aws_managed_arn(policy_arn),
            "default_version_id": None,
            "document": None,
            "document_status": "not_collected",
        }
        try:
            policy = self.iam.get_policy(PolicyArn=policy_arn)["Policy"]
            entry["policy_name"] = policy.get("PolicyName", entry["policy_name"])
            entry["default_version_id"] = policy.get("DefaultVersionId")
        except (ClientError, BotoCoreError) as exc:
            self.errors.append(collection_error("GetPolicy", exc, role_name))
            entry["document_status"] = _status_for(exc)
            self._managed_cache[policy_arn] = entry
            return dict(entry)

        if entry["default_version_id"]:
            try:
                version = self.iam.get_policy_version(PolicyArn=policy_arn, VersionId=entry["default_version_id"])
                raw_document = version["PolicyVersion"]["Document"]
                entry["document"] = normalize_policy_document(raw_document)
                entry["document_status"] = "ok"
            except PolicyParseError as exc:
                logger.warning("Malformed managed policy document %s: %s", policy_arn, exc.message)
                self.errors.append(
                    {
                        "operation": "GetPolicyVersion",
                        "error_code": "MalformedPolicyDocument",
                        "message": exc.message,
                        "role_name": role_name,
                        "missing_permission": None,
                    }
                )
                entry["document_status"] = "malformed"
            except (ClientError, BotoCoreError) as exc:
                self.errors.append(collection_error("GetPolicyVersion", exc, role_name))
                entry["document_status"] = _status_for(exc)

        self._managed_cache[policy_arn] = entry
        return dict(entry)

    def attached_policies(self, role_name: str) -> list[dict] | None:
        """Return attached managed policies, or None if the list call itself failed."""
        attached = []
        try:
            paginator = self.iam.get_paginator("list_attached_role_policies")
            for page in paginator.paginate(RoleName=role_name):
                attached.extend(page.get("AttachedPolicies", []))
        except (ClientError, BotoCoreError) as exc:
            self.errors.append(collection_error("ListAttachedRolePolicies", exc, role_name))
            return None

        unique = {item["PolicyArn"]: item for item in attached}
        return [
            self.managed_policy(arn, unique[arn].get("PolicyName"), role_name)
            for arn in sorted(unique)
        ]

    # -- inline policies --------------------------------------------------

    def inline_policies(self, role_name: str) -> list[dict] | None:
        names = []
        try:
            paginator = self.iam.get_paginator("list_role_policies")
            for page in paginator.paginate(RoleName=role_name):
                names.extend(page.get("PolicyNames", []))
        except (ClientError, BotoCoreError) as exc:
            self.errors.append(collection_error("ListRolePolicies", exc, role_name))
            return None

        policies = []
        for name in sorted(set(names)):
            entry = {"policy_name": name, "document": None, "document_status": "not_collected"}
            try:
                response = self.iam.get_role_policy(RoleName=role_name, PolicyName=name)
                entry["document"] = normalize_policy_document(response["PolicyDocument"])
                entry["document_status"] = "ok"
            except PolicyParseError as exc:
                self.errors.append(
                    {
                        "operation": "GetRolePolicy",
                        "error_code": "MalformedPolicyDocument",
                        "message": exc.message,
                        "role_name": role_name,
                        "missing_permission": None,
                    }
                )
                entry["document_status"] = "malformed"
            except (ClientError, BotoCoreError) as exc:
                # A policy deleted between List and Get is reported as not_found.
                self.errors.append(collection_error("GetRolePolicy", exc, role_name))
                entry["document_status"] = _status_for(exc)
            policies.append(entry)
        return policies

    # -- permissions boundary ---------------------------------------------

    def permissions_boundary(self, boundary: dict | None, role_name: str) -> dict | None:
        if not boundary or not boundary.get("PermissionsBoundaryArn"):
            return None
        return self.managed_policy(boundary["PermissionsBoundaryArn"], None, role_name)
