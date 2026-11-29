"""Collector tests using botocore Stubber. No network calls and no credentials are used."""

import json
from datetime import datetime, timezone
from urllib.parse import quote

import boto3
import pytest
from botocore import UNSIGNED
from botocore.config import Config
from botocore.stub import Stubber

from collector.iam_roles import collect_iam_inventory
from common.errors import AwsPermissionError
from tests.conftest import ACCOUNT

ROLE_TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
CREATED = datetime(2025, 1, 1, tzinfo=timezone.utc)
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/AppPolicy"


class FakeSession:
    """Mimics boto3.Session.client() and returns pre-stubbed clients."""

    def __init__(self, clients):
        self.clients = clients

    def client(self, service, config=None):
        return self.clients[service]


def unsigned_client(service):
    return boto3.client(service, region_name="us-east-1", config=Config(signature_version=UNSIGNED))


def role_summary(name):
    return {
        "Path": "/",
        "RoleName": name,
        "RoleId": "AROAEXAMPLE" + name.upper()[:9].ljust(9, "X"),
        "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
        "CreateDate": CREATED,
        "AssumeRolePolicyDocument": quote(json.dumps(ROLE_TRUST)),
    }


@pytest.fixture
def clients():
    sts, iam = unsigned_client("sts"), unsigned_client("iam")
    sts_stub, iam_stub = Stubber(sts), Stubber(iam)
    sts_stub.add_response(
        "get_caller_identity", {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/auditor", "UserId": "AIDAEXAMPLE"}
    )
    return sts, iam, sts_stub, iam_stub


def add_role_details(iam_stub, name, attached=None, inline_names=None, last_used=None, managed_calls=None, inline_calls=None):
    """Queue stub responses in the exact order the collector calls the IAM API."""
    detail = role_summary(name)
    detail["MaxSessionDuration"] = 3600
    detail["RoleLastUsed"] = last_used or {}
    iam_stub.add_response("get_role", {"Role": detail}, {"RoleName": name})
    iam_stub.add_response(
        "list_attached_role_policies", {"AttachedPolicies": attached or [], "IsTruncated": False}, {"RoleName": name}
    )
    if managed_calls:
        managed_calls()
    iam_stub.add_response(
        "list_role_policies", {"PolicyNames": inline_names or [], "IsTruncated": False}, {"RoleName": name}
    )
    if inline_calls:
        inline_calls()


def test_paginates_roles_and_collects_policies(clients):
    sts, iam, sts_stub, iam_stub = clients
    iam_stub.add_response("list_roles", {"Roles": [role_summary("alpha")], "IsTruncated": True, "Marker": "m1"}, {})
    iam_stub.add_response("list_roles", {"Roles": [role_summary("beta")], "IsTruncated": False}, {"Marker": "m1"})

    def alpha_managed():
        iam_stub.add_response("get_policy", {"Policy": {"PolicyName": "AppPolicy", "Arn": POLICY_ARN, "DefaultVersionId": "v3"}}, {"PolicyArn": POLICY_ARN})
        iam_stub.add_response(
            "get_policy_version",
            {"PolicyVersion": {"Document": quote(json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})), "VersionId": "v3", "IsDefaultVersion": True}},
            {"PolicyArn": POLICY_ARN, "VersionId": "v3"},
        )

    def alpha_inline():
        iam_stub.add_response(
            "get_role_policy",
            {"RoleName": "alpha", "PolicyName": "inline-one", "PolicyDocument": '{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}}'},
            {"RoleName": "alpha", "PolicyName": "inline-one"},
        )

    add_role_details(
        iam_stub,
        "alpha",
        attached=[{"PolicyName": "AppPolicy", "PolicyArn": POLICY_ARN}],
        inline_names=["inline-one"],
        last_used={"LastUsedDate": CREATED, "Region": "us-east-1"},
        managed_calls=alpha_managed,
        inline_calls=alpha_inline,
    )
    # beta shares the managed policy: the cached document is reused (no extra GetPolicy calls).
    add_role_details(iam_stub, "beta", attached=[{"PolicyName": "AppPolicy", "PolicyArn": POLICY_ARN}])

    with sts_stub, iam_stub:
        inventory = collect_iam_inventory(FakeSession({"sts": sts, "iam": iam}), region="us-east-1")
        iam_stub.assert_no_pending_responses()

    assert inventory["account_id"] == ACCOUNT
    assert inventory["status"] == "complete"
    alpha, beta = inventory["roles"]
    assert alpha["role_name"] == "alpha" and beta["role_name"] == "beta"
    assert alpha["attached_managed_policies"][0]["default_version_id"] == "v3"
    assert alpha["attached_managed_policies"][0]["document"]["Statement"][0]["Action"] == ["s3:GetObject"]
    assert alpha["inline_policies"][0]["document"]["Statement"][0]["Action"] == ["sqs:SendMessage"]
    assert alpha["last_used"] == {"status": "used", "last_used_date": "2025-01-01T00:00:00Z", "region": "us-east-1"}
    assert beta["last_used"]["status"] == "not_used_in_tracking_period"
    assert alpha["trust_policy_status"] == "ok"


def test_access_denied_on_policy_version_is_recorded_not_hidden(clients):
    sts, iam, sts_stub, iam_stub = clients
    iam_stub.add_response("list_roles", {"Roles": [role_summary("alpha")], "IsTruncated": False}, {})
    def managed_calls():
        iam_stub.add_response("get_policy", {"Policy": {"PolicyName": "AppPolicy", "Arn": POLICY_ARN, "DefaultVersionId": "v1"}}, {"PolicyArn": POLICY_ARN})
        iam_stub.add_client_error("get_policy_version", service_error_code="AccessDenied", service_message="denied", http_status_code=403)

    add_role_details(iam_stub, "alpha", attached=[{"PolicyName": "AppPolicy", "PolicyArn": POLICY_ARN}], managed_calls=managed_calls)

    with sts_stub, iam_stub:
        inventory = collect_iam_inventory(FakeSession({"sts": sts, "iam": iam}))

    assert inventory["status"] == "partial"
    policy = inventory["roles"][0]["attached_managed_policies"][0]
    assert policy["document"] is None and policy["document_status"] == "access_denied"
    [error] = inventory["collection_errors"]
    assert error["missing_permission"] == "iam:GetPolicyVersion"
    assert error["role_name"] == "alpha"


def test_deleted_inline_policy_and_malformed_document(clients):
    sts, iam, sts_stub, iam_stub = clients
    iam_stub.add_response("list_roles", {"Roles": [role_summary("alpha")], "IsTruncated": False}, {})
    def inline_calls():
        iam_stub.add_response(
            "get_role_policy",
            {"RoleName": "alpha", "PolicyName": "broken", "PolicyDocument": '{"Statement":[{"Effect":"Allow"}]}'},
            {"RoleName": "alpha", "PolicyName": "broken"},
        )
        iam_stub.add_client_error("get_role_policy", service_error_code="NoSuchEntity", http_status_code=404)

    add_role_details(iam_stub, "alpha", inline_names=["gone", "broken"], inline_calls=inline_calls)

    with sts_stub, iam_stub:
        inventory = collect_iam_inventory(FakeSession({"sts": sts, "iam": iam}))

    statuses = {p["policy_name"]: p["document_status"] for p in inventory["roles"][0]["inline_policies"]}
    assert statuses == {"broken": "malformed", "gone": "not_found"}
    assert inventory["status"] == "partial"


def test_list_roles_access_denied_is_fatal(clients):
    sts, iam, sts_stub, iam_stub = clients
    iam_stub.add_client_error("list_roles", service_error_code="AccessDenied", http_status_code=403)
    with sts_stub, iam_stub, pytest.raises(AwsPermissionError) as excinfo:
        collect_iam_inventory(FakeSession({"sts": sts, "iam": iam}))
    assert excinfo.value.details["missing_permission"] == "iam:ListRoles"
