"""Shared fixtures and builders for engine tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ENGINE_DIR = Path(__file__).resolve().parent.parent
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from common.policy import normalize_policy_document  # noqa: E402
from common.schemas import SchemaValidator  # noqa: E402
from config import PROJECT_ROOT  # noqa: E402

ACCOUNT = "123456789012"
OTHER_ACCOUNT = "210987654321"


def policy(*statements) -> dict:
    return normalize_policy_document({"Version": "2012-10-17", "Statement": list(statements)})


def allow(action, resource="*", condition=None) -> dict:
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    if condition:
        statement["Condition"] = condition
    return statement


def deny(action, resource="*", condition=None) -> dict:
    statement = {"Effect": "Deny", "Action": action, "Resource": resource}
    if condition:
        statement["Condition"] = condition
    return statement


def trust_statement(principal, condition=None, action="sts:AssumeRole") -> dict:
    statement = {"Effect": "Allow", "Principal": principal, "Action": action}
    if condition:
        statement["Condition"] = condition
    return statement


def make_role(name="test-role", inline=None, managed=None, trust=None, boundary=None, **extra) -> dict:
    """Build a schema-valid role. inline: {name: document}; managed: [(name, document)]."""
    role = {
        "role_name": name,
        "role_id": "AROATEST" + name.upper().replace("-", "")[:12],
        "arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
        "path": "/",
        "create_date": "2026-01-01T00:00:00Z",
        "description": None,
        "max_session_duration": 3600,
        "trust_policy": trust if trust is not None else policy(trust_statement({"Service": "ec2.amazonaws.com"})),
        "trust_policy_status": "ok",
        "attached_managed_policies": [
            {
                "policy_name": pname,
                "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/{pname}",
                "is_aws_managed": False,
                "default_version_id": "v1",
                "document": document,
                "document_status": "ok" if document is not None else "access_denied",
            }
            for pname, document in (managed or [])
        ],
        "inline_policies": [
            {"policy_name": pname, "document": document, "document_status": "ok"}
            for pname, document in sorted((inline or {}).items())
        ],
        "permissions_boundary": boundary,
        "last_used": {"status": "unavailable", "last_used_date": None, "region": None},
        "tags": [],
    }
    role.update(extra)
    return role


def make_inventory(roles, account_id=ACCOUNT, errors=None) -> dict:
    return {
        "account_id": account_id,
        "partition": "aws",
        "aws_region": "us-east-1",
        "roles": roles,
        "collection_errors": errors or [],
        "status": "partial" if errors else "complete",
    }


@pytest.fixture
def validator():
    return SchemaValidator(PROJECT_ROOT / "shared" / "schemas")


@pytest.fixture
def data_dir(tmp_path):
    (tmp_path / "snapshots").mkdir()
    (tmp_path / "reports").mkdir()
    return tmp_path
