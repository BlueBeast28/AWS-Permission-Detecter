"""Trust policy (AssumeRolePolicyDocument) retrieval and normalization.

GetRole returns the trust policy URL-encoded on the wire; Boto3 normally
decodes it into a dict, but both shapes are accepted here.
"""

from __future__ import annotations

import logging

from common.errors import PolicyParseError
from common.policy import normalize_policy_document

logger = logging.getLogger(__name__)


def extract_trust_policy(role_detail: dict, errors: list) -> tuple[dict | None, str]:
    """Return (normalized trust policy or None, document_status)."""
    raw = role_detail.get("AssumeRolePolicyDocument")
    role_name = role_detail.get("RoleName")
    if raw is None:
        errors.append(
            {
                "operation": "GetRole",
                "error_code": "MissingTrustPolicy",
                "message": "GetRole returned no AssumeRolePolicyDocument.",
                "role_name": role_name,
                "missing_permission": None,
            }
        )
        return None, "not_collected"
    try:
        return normalize_policy_document(raw), "ok"
    except PolicyParseError as exc:
        logger.warning("Malformed trust policy for role %s: %s", role_name, exc.message)
        errors.append(
            {
                "operation": "GetRole",
                "error_code": "MalformedPolicyDocument",
                "message": f"Trust policy could not be parsed: {exc.message}",
                "role_name": role_name,
                "missing_permission": None,
            }
        )
        return None, "malformed"
