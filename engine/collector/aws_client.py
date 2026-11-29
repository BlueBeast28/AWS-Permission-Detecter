"""Boto3 session creation and AWS error translation.

Credentials are resolved by Boto3's standard provider chain (environment,
shared config/credentials files and AWS_PROFILE, SSO, container or instance
role). The engine never accepts credential values as arguments.
"""

from __future__ import annotations

import logging

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    TokenRetrievalError,
)

from common.errors import AwsApiError, AwsCredentialsError, AwsPermissionError

logger = logging.getLogger(__name__)

ACCESS_DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedAccess",
    "AuthorizationError",
}
CREDENTIAL_ERROR_CODES = {
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidClientTokenId",
    "SignatureDoesNotMatch",
    "UnrecognizedClientException",
}

# Maps the botocore operation name to the IAM permission it needs.
OPERATION_PERMISSIONS = {
    "GetCallerIdentity": "sts:GetCallerIdentity",
    "ListRoles": "iam:ListRoles",
    "GetRole": "iam:GetRole",
    "ListAttachedRolePolicies": "iam:ListAttachedRolePolicies",
    "ListRolePolicies": "iam:ListRolePolicies",
    "GetRolePolicy": "iam:GetRolePolicy",
    "GetPolicy": "iam:GetPolicy",
    "GetPolicyVersion": "iam:GetPolicyVersion",
    "ListRoleTags": "iam:ListRoleTags",
}


def create_session(profile: str | None, region: str):
    try:
        return boto3.Session(profile_name=profile, region_name=region)
    except ProfileNotFound as exc:
        raise AwsCredentialsError(
            "The configured AWS profile was not found.",
            {"profile": profile, "hint": "Check AWS_PROFILE and ~/.aws/config."},
        ) from exc


def client(session, service: str, max_attempts: int):
    config = Config(retries={"max_attempts": max_attempts, "mode": "standard"}, user_agent_extra="iam-drift-auditor")
    return session.client(service, config=config)


def error_code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "Unknown")


def is_access_denied(exc: Exception) -> bool:
    return isinstance(exc, ClientError) and error_code(exc) in ACCESS_DENIED_CODES


def is_not_found(exc: Exception) -> bool:
    return isinstance(exc, ClientError) and error_code(exc) == "NoSuchEntity"


def missing_permission(operation: str) -> str | None:
    return OPERATION_PERMISSIONS.get(operation)


def safe_message(exc: Exception) -> str:
    """Error text suitable for logs and snapshots. AWS error messages do not contain secrets."""
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Message", "") or error_code(exc)
    return str(exc)[:500]


def translate_fatal(exc: Exception, operation: str) -> Exception:
    """Convert a botocore error that prevents collection into an engine error."""
    if isinstance(exc, (NoCredentialsError, PartialCredentialsError)):
        return AwsCredentialsError(
            "No usable AWS credentials were found by the Boto3 credential provider chain.",
            {"hint": "Configure an AWS CLI profile (aws configure / aws sso login) or run with an IAM role."},
        )
    if isinstance(exc, TokenRetrievalError):
        return AwsCredentialsError("The AWS SSO token could not be refreshed. Run 'aws sso login'.")
    if isinstance(exc, ClientError):
        code = error_code(exc)
        if code in ACCESS_DENIED_CODES:
            return AwsPermissionError(
                f"Access denied for {operation}.",
                {"operation": operation, "missing_permission": missing_permission(operation), "aws_error_code": code},
            )
        if code in CREDENTIAL_ERROR_CODES:
            return AwsCredentialsError(
                "AWS rejected the credentials (expired or invalid).",
                {"operation": operation, "aws_error_code": code},
            )
        return AwsApiError(
            f"AWS API error during {operation}.",
            {"operation": operation, "aws_error_code": code, "message": safe_message(exc)},
        )
    if isinstance(exc, BotoCoreError):
        return AwsApiError(f"AWS SDK error during {operation}.", {"operation": operation, "message": safe_message(exc)})
    return exc


def collection_error(operation: str, exc: Exception, role_name: str | None = None) -> dict:
    """A non-fatal error recorded in the snapshot so the UI can show the gap."""
    code = error_code(exc) if isinstance(exc, ClientError) else type(exc).__name__
    denied = is_access_denied(exc)
    logger.warning("Collection error in %s (role=%s): %s", operation, role_name, code)
    return {
        "operation": operation,
        "error_code": code,
        "message": safe_message(exc),
        "role_name": role_name,
        "missing_permission": missing_permission(operation) if denied else None,
    }
