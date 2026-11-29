"""Synthetic demo data for IAM Drift Auditor.

Every value here is invented and labeled as demo data. The account IDs are
the placeholder ranges AWS uses in its own documentation. Nothing in this file
was collected from a real AWS account.

The module exposes build_demo_inventories() -> (baseline, current), used by
`python engine/main.py demo` and `python engine/main.py collect --mode demo`.
Running this file directly seeds demo snapshots and reports:

  python scripts/generate_demo_data.py [--force]

The baseline -> current changes demonstrate:
  * action expansion (new S3 write/delete, iam:PassRole, AdministratorAccess)
  * resource expansion (reports/* prefix -> whole bucket)
  * Allow condition removal (s3:prefix condition dropped)
  * trust drift (new cross-account principal, weakened OIDC 'sub', removed
    ExternalId, removed MFA, constrained wildcard principal)
  * permissions boundary removal, Deny guardrail removal
  * managed policy version change, role creation and deletion
  * harmless metadata change and session duration change
  * an access-denied collection gap (analysis_gap finding)
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent.parent / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from common.policy import normalize_policy_document  # noqa: E402

DEMO_ACCOUNT = "111122223333"
PARTNER_ACCOUNT = "444455556666"
VENDOR_ACCOUNT = "777788889999"
SHARED_ACCOUNT = "222233334444"
NEW_PARTNER_ACCOUNT = "999900001111"
OIDC_PROVIDER = f"arn:aws:iam::{DEMO_ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
BUCKET = "example-analytics-bucket"
DEMO_TAG = {"key": "demo-data", "value": "synthetic"}


def doc(*statements):
    return normalize_policy_document({"Version": "2012-10-17", "Statement": list(statements)})


def allow(actions, resources="*", condition=None, sid=None):
    statement = {"Effect": "Allow", "Action": actions, "Resource": resources}
    if condition:
        statement["Condition"] = condition
    if sid:
        statement["Sid"] = sid
    return statement


def deny(actions, resources="*", sid=None):
    statement = {"Effect": "Deny", "Action": actions, "Resource": resources}
    if sid:
        statement["Sid"] = sid
    return statement


def trust(*statements):
    return doc(*statements)


def trust_stmt(principal, action="sts:AssumeRole", condition=None):
    statement = {"Effect": "Allow", "Principal": principal, "Action": action}
    if condition:
        statement["Condition"] = condition
    return statement


def service_trust(service):
    return trust(trust_stmt({"Service": service}))


def managed(name, document, aws_managed=True, version="v1", status="ok"):
    account = "aws" if aws_managed else DEMO_ACCOUNT
    return {
        "policy_name": name,
        "policy_arn": f"arn:aws:iam::{account}:policy/{name}",
        "is_aws_managed": aws_managed,
        "default_version_id": version,
        "document": document if status == "ok" else None,
        "document_status": status,
    }


def inline(name, document):
    return {"policy_name": name, "document": document, "document_status": "ok"}


def role(name, trust_policy, *, managed_policies=(), inline_policies=(), boundary=None, description=None,
         tags=(), max_session=3600, created="2025-03-14T09:30:00Z", last_used=None, role_id=None):
    return {
        "role_name": name,
        "role_id": role_id or "AROADEMO" + "".join(c for c in name.upper() if c.isalnum())[:13].ljust(13, "X"),
        "arn": f"arn:aws:iam::{DEMO_ACCOUNT}:role/{name}",
        "path": "/",
        "create_date": created,
        "description": description,
        "max_session_duration": max_session,
        "trust_policy": trust_policy,
        "trust_policy_status": "ok",
        "attached_managed_policies": sorted(managed_policies, key=lambda p: p["policy_arn"]),
        "inline_policies": sorted(inline_policies, key=lambda p: p["policy_name"]),
        "permissions_boundary": boundary,
        "last_used": last_used or {"status": "used", "last_used_date": "2026-10-20T11:02:00Z", "region": "us-east-1"},
        "tags": sorted([DEMO_TAG, *tags], key=lambda t: t["key"]),
    }


# Abbreviated synthetic versions of AWS managed policies (not the real documents).
READ_ONLY = doc(allow(["s3:Get*", "s3:List*", "ec2:Describe*", "iam:Get*", "iam:List*", "cloudwatch:Get*", "logs:Describe*"]))
ADMIN = doc(allow("*"))
LAMBDA_BASIC = doc(allow(["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]))
SSM_CORE = doc(allow(["ssm:UpdateInstanceInformation", "ssmmessages:*", "ec2messages:*"]))
SUPPORT = doc(allow(["support:*"]))
SUPPORT_BOUNDARY = doc(allow(["support:*", "iam:Get*", "iam:List*", "cloudtrail:LookupEvents"]))
STACK_ARN = f"arn:aws:cloudformation:us-east-1:{DEMO_ACCOUNT}:stack/payments-*/*"
DEPLOY_V1 = doc(allow(["cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:DescribeStacks"], STACK_ARN))
DEPLOY_V2 = doc(
    allow(["cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:DescribeStacks"], STACK_ARN),
    allow(["iam:PassRole"], "*"),
)


def _baseline_roles():
    github_trust = trust_stmt(
        {"Federated": OIDC_PROVIDER},
        "sts:AssumeRoleWithWebIdentity",
        {
            "StringEquals": {
                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                "token.actions.githubusercontent.com:sub": "repo:example-org/payments-api:ref:refs/heads/main",
            }
        },
    )
    return [
        role(
            "app-data-processor",
            service_trust("ecs-tasks.amazonaws.com"),
            inline_policies=[
                inline(
                    "data-access",
                    doc(
                        allow("s3:GetObject", f"arn:aws:s3:::{BUCKET}/reports/*"),
                        allow("s3:ListBucket", f"arn:aws:s3:::{BUCKET}", {"StringLike": {"s3:prefix": "reports/*"}}),
                    ),
                )
            ],
            description="Processes nightly analytics reports",
        ),
        role(
            "ci-deploy-role",
            trust(github_trust),
            managed_policies=[managed("PaymentsDeployPolicy", DEPLOY_V1, aws_managed=False, version="v1")],
            description="GitHub Actions deployment role for payments-api",
        ),
        role("analytics-readonly", trust(trust_stmt({"AWS": f"arn:aws:iam::{DEMO_ACCOUNT}:root"})),
             managed_policies=[managed("ReadOnlyAccess", READ_ONLY)], description="Read-only analyst access"),
        role(
            "lambda-orders-processor",
            service_trust("lambda.amazonaws.com"),
            managed_policies=[managed("AWSLambdaBasicExecutionRole", LAMBDA_BASIC)],
            inline_policies=[
                inline(
                    "orders-table",
                    doc(allow(["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query"],
                              f"arn:aws:dynamodb:us-east-1:{DEMO_ACCOUNT}:table/orders")),
                )
            ],
        ),
        role("legacy-batch-role", service_trust("batch.amazonaws.com"),
             inline_policies=[inline("legacy-s3", doc(allow(["s3:GetObject"], "arn:aws:s3:::legacy-batch-input/*")))],
             created="2023-01-10T08:00:00Z",
             last_used={"status": "not_used_in_tracking_period", "last_used_date": None, "region": None}),
        role(
            "support-audit-role",
            trust(trust_stmt({"AWS": f"arn:aws:iam::{DEMO_ACCOUNT}:root"})),
            managed_policies=[managed("AWSSupportAccess", SUPPORT)],
            boundary=managed("SupportBoundary", SUPPORT_BOUNDARY, aws_managed=False),
        ),
        role(
            "vendor-access-role",
            trust(trust_stmt({"AWS": f"arn:aws:iam::{VENDOR_ACCOUNT}:root"}, condition={"StringEquals": {"sts:ExternalId": "vendor-7f3c1-demo"}})),
            inline_policies=[inline("vendor-bucket", doc(allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::example-vendor-exchange/*")))],
            description="Third-party monitoring vendor access",
        ),
        role("web-server-instance", service_trust("ec2.amazonaws.com"),
             managed_policies=[managed("AmazonSSMManagedInstanceCore", SSM_CORE)]),
        role(
            "backup-operator",
            service_trust("backup.amazonaws.com"),
            inline_policies=[
                inline(
                    "backup-guardrails",
                    doc(
                        allow("backup:*"),
                        deny(["backup:DeleteBackupVault", "backup:DeleteRecoveryPoint"], sid="ProtectBackups"),
                    ),
                )
            ],
        ),
        role("reporting-role", service_trust("lambda.amazonaws.com"),
             inline_policies=[inline("reports-read", doc(allow(["athena:StartQueryExecution", "athena:GetQueryResults"])))],
             description="Weekly reporting jobs", tags=[{"key": "owner", "value": "data-team"}]),
        role(
            "breakglass-admin",
            trust(trust_stmt({"AWS": f"arn:aws:iam::{DEMO_ACCOUNT}:root"}, condition={"Bool": {"aws:MultiFactorAuthPresent": True}})),
            managed_policies=[managed("AdministratorAccess", ADMIN)],
            description="Emergency administrator access (MFA required)",
            last_used={"status": "not_used_in_tracking_period", "last_used_date": None, "region": None},
        ),
        role("org-shared-reader", trust(trust_stmt({"AWS": f"arn:aws:iam::{SHARED_ACCOUNT}:root"})),
             inline_policies=[inline("shared-read", doc(allow("s3:GetObject", "arn:aws:s3:::example-org-shared/*")))]),
    ]


def build_demo_inventories() -> tuple[dict, dict]:
    baseline_roles = _baseline_roles()
    current = {r["role_name"]: copy.deepcopy(r) for r in baseline_roles}

    current["app-data-processor"]["inline_policies"] = [
        inline(
            "data-access",
            doc(
                allow(["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], f"arn:aws:s3:::{BUCKET}/*"),
                allow("s3:GetObject", f"arn:aws:s3:::{BUCKET}/reports/*"),
                allow("s3:ListBucket", f"arn:aws:s3:::{BUCKET}"),
            ),
        )
    ]

    current["ci-deploy-role"]["trust_policy"] = trust(
        trust_stmt(
            {"Federated": OIDC_PROVIDER},
            "sts:AssumeRoleWithWebIdentity",
            {
                "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
                "StringLike": {"token.actions.githubusercontent.com:sub": "repo:example-org/*"},
            },
        ),
        trust_stmt({"AWS": f"arn:aws:iam::{PARTNER_ACCOUNT}:root"}),
    )
    current["ci-deploy-role"]["attached_managed_policies"] = [
        managed("PaymentsDeployPolicy", DEPLOY_V2, aws_managed=False, version="v2")
    ]

    current["analytics-readonly"]["attached_managed_policies"] = sorted(
        [managed("ReadOnlyAccess", READ_ONLY), managed("AdministratorAccess", ADMIN)], key=lambda p: p["policy_arn"]
    )

    current["lambda-orders-processor"]["inline_policies"] = sorted(
        current["lambda-orders-processor"]["inline_policies"]
        + [inline("ops-debug", doc(allow(["iam:PassRole", "lambda:UpdateFunctionCode"])))],
        key=lambda p: p["policy_name"],
    )

    del current["legacy-batch-role"]

    current["partner-integration-role"] = role(
        "partner-integration-role",
        trust(trust_stmt({"AWS": f"arn:aws:iam::{NEW_PARTNER_ACCOUNT}:root"}, condition={"StringEquals": {"sts:ExternalId": "partner-91ab-demo"}})),
        inline_policies=[inline("partner-sqs", doc(allow(["sqs:SendMessage"], f"arn:aws:sqs:us-east-1:{DEMO_ACCOUNT}:partner-inbound")))],
        created="2026-10-27T15:12:00Z",
        last_used={"status": "not_used_in_tracking_period", "last_used_date": None, "region": None},
        description="Partner order feed (new)",
    )

    current["support-audit-role"]["permissions_boundary"] = None

    current["vendor-access-role"]["trust_policy"] = trust(trust_stmt({"AWS": f"arn:aws:iam::{VENDOR_ACCOUNT}:root"}))

    current["web-server-instance"]["attached_managed_policies"] = [
        managed("AmazonSSMManagedInstanceCore", SSM_CORE, status="access_denied")
    ]

    current["backup-operator"]["inline_policies"] = [
        inline(
            "backup-guardrails",
            doc(
                allow("backup:*"),
                deny(["backup:DeleteBackupVault"], sid="ProtectVaults"),
                deny(["backup:DeleteBackupPlan"], sid="ProtectPlans"),
            ),
        )
    ]

    current["reporting-role"]["description"] = "Weekly and monthly reporting jobs"
    current["reporting-role"]["tags"] = sorted([DEMO_TAG, {"key": "owner", "value": "analytics-team"}], key=lambda t: t["key"])
    current["reporting-role"]["max_session_duration"] = 43200

    current["breakglass-admin"]["trust_policy"] = trust(trust_stmt({"AWS": f"arn:aws:iam::{DEMO_ACCOUNT}:root"}))

    current["org-shared-reader"]["trust_policy"] = trust(
        trust_stmt("*", condition={"StringEquals": {"aws:PrincipalOrgID": "o-exampleorgid"}})
    )

    base_inventory = {
        "account_id": DEMO_ACCOUNT,
        "partition": "aws",
        "aws_region": "us-east-1",
        "roles": baseline_roles,
        "collection_errors": [],
        "status": "complete",
    }
    current_inventory = {
        "account_id": DEMO_ACCOUNT,
        "partition": "aws",
        "aws_region": "us-east-1",
        "roles": sorted(current.values(), key=lambda r: r["role_name"]),
        "collection_errors": [
            {
                "operation": "GetPolicyVersion",
                "error_code": "AccessDenied",
                "message": "Synthetic demo error: not authorized to perform iam:GetPolicyVersion.",
                "role_name": "web-server-instance",
                "missing_permission": "iam:GetPolicyVersion",
            }
        ],
        "status": "partial",
    }
    return base_inventory, current_inventory


if __name__ == "__main__":
    from main import main as engine_main  # noqa: E402

    sys.exit(engine_main(["demo", *sys.argv[1:]]))
