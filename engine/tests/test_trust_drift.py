from detection.trust_drift import detect_trust_drift
from tests.conftest import ACCOUNT, OTHER_ACCOUNT, make_role, policy, trust_statement

OIDC = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"


def run(base_statements, cur_statements, account=ACCOUNT):
    base = make_role(trust=policy(*base_statements))
    cur = make_role(trust=policy(*cur_statements))
    return detect_trust_drift(base, cur, account)


def factor_ids(draft):
    return {f["id"] for f in draft["factors"]}


EC2 = trust_statement({"Service": "ec2.amazonaws.com"})


def test_unchanged_trust_policy_has_no_findings():
    assert run([EC2], [EC2]) == []


def test_new_service_principal_is_a_configuration_change():
    [draft] = run([EC2], [EC2, trust_statement({"Service": "lambda.amazonaws.com"})])
    assert draft["classification"] == "configuration_change"
    assert factor_ids(draft) == {"new_service_trust"}


def test_new_cross_account_principal_without_conditions():
    [draft] = run([EC2], [EC2, trust_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"})])
    assert draft["classification"] == "potential_trust_exposure"
    assert {"cross_account_trust", "no_trust_conditions"} <= factor_ids(draft)
    assert draft["evidence"]["principal_kind"] == "cross_account"


def test_cross_account_with_external_id_is_scored_lower():
    stmt = trust_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"}, {"StringEquals": {"sts:ExternalId": "abc"}})
    [draft] = run([EC2], [EC2, stmt])
    assert "no_trust_conditions" not in factor_ids(draft)
    assert any("external ID" in o for o in draft["evidence"]["observations"])


def test_same_account_principal_is_not_cross_account():
    [draft] = run([EC2], [EC2, trust_statement({"AWS": f"arn:aws:iam::{ACCOUNT}:role/admin"})])
    assert factor_ids(draft) == {"same_account_principal_trust"}


def test_bare_account_id_equals_root_arn():
    a = trust_statement({"AWS": OTHER_ACCOUNT})
    b = trust_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"})
    assert run([a], [b]) == []


def test_unconstrained_wildcard_principal_is_public_trust():
    [draft] = run([EC2], [EC2, trust_statement("*")])
    assert {"public_trust_principal", "no_trust_conditions"} <= factor_ids(draft)


def test_wildcard_with_org_condition_is_not_public():
    """False-positive-prone case: '*' limited to the organization."""
    stmt = trust_statement({"AWS": "*"}, {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}})
    [draft] = run([EC2], [EC2, stmt])
    assert factor_ids(draft) == {"constrained_wildcard_trust"}
    assert draft["confidence"] == "medium"


def test_external_id_removed():
    principal = {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"}
    [draft] = run(
        [trust_statement(principal, {"StringEquals": {"sts:ExternalId": "abc"}})],
        [trust_statement(principal)],
    )
    assert {"trust_condition_weakened", "external_id_removed", "cross_account_trust"} <= factor_ids(draft)
    assert draft["evidence"]["became_unconditioned"] is True


def test_mfa_requirement_removed():
    principal = {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}
    [draft] = run(
        [trust_statement(principal, {"Bool": {"aws:MultiFactorAuthPresent": True}})],
        [trust_statement(principal)],
    )
    assert "mfa_requirement_removed" in factor_ids(draft)


def test_mfa_value_flipped_to_false_counts_as_removed():
    principal = {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}
    [draft] = run(
        [trust_statement(principal, {"Bool": {"aws:MultiFactorAuthPresent": "true"}})],
        [trust_statement(principal, {"Bool": {"aws:MultiFactorAuthPresent": "false"}})],
    )
    assert "mfa_requirement_removed" in factor_ids(draft)


def test_oidc_subject_broadened_with_wildcard():
    sub = "token.actions.githubusercontent.com:sub"
    [draft] = run(
        [trust_statement({"Federated": OIDC}, {"StringEquals": {sub: "repo:org/app:ref:refs/heads/main"}}, "sts:AssumeRoleWithWebIdentity")],
        [trust_statement({"Federated": OIDC}, {"StringLike": {sub: "repo:org/*"}}, "sts:AssumeRoleWithWebIdentity")],
    )
    assert {"trust_condition_weakened", "wildcard_condition_value", "federated_trust_change"} <= factor_ids(draft)
    assert draft["analysis_method"] == "heuristic"


def test_new_oidc_provider_without_subject_condition():
    aud = {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}
    [draft] = run([EC2], [EC2, trust_statement({"Federated": OIDC}, aud, "sts:AssumeRoleWithWebIdentity")])
    assert "oidc_subject_unrestricted" in factor_ids(draft)


def test_source_account_value_change_is_not_labeled_weakening():
    principal = {"Service": "sns.amazonaws.com"}
    [draft] = run(
        [trust_statement(principal, {"StringEquals": {"aws:SourceAccount": ACCOUNT}})],
        [trust_statement(principal, {"StringEquals": {"aws:SourceAccount": OTHER_ACCOUNT}})],
    )
    assert draft["classification"] == "configuration_change"
    assert draft["evidence"]["changed_conditions"][0]["key"] == "aws:SourceAccount"


def test_added_condition_is_not_reported():
    principal = {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"}
    assert run([trust_statement(principal)], [trust_statement(principal, {"StringEquals": {"sts:ExternalId": "x"}})]) == []


def test_removed_principal_is_permission_reduction():
    other = trust_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"})
    [draft] = run([EC2, other], [EC2])
    assert draft["classification"] == "permission_reduction"
    assert factor_ids(draft) == {"permission_reduction"}


def test_unavailable_trust_policy_is_skipped():
    base = make_role()
    cur = make_role(trust=None)
    cur["trust_policy"] = None
    cur["trust_policy_status"] = "access_denied"
    assert detect_trust_drift(base, cur, ACCOUNT) == []


def test_unknown_own_account_lowers_confidence():
    [draft] = run([EC2], [EC2, trust_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"})], account=None)
    assert draft["confidence"] == "medium"
    assert draft["uncertainty"]
