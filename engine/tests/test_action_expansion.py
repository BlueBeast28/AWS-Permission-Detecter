from common.arn import NO, UNKNOWN, YES, action_covers
from detection.action_expansion import analyze_action_changes, detect_action_expansion
from detection.permissions import statements_from_document
from tests.conftest import allow, deny, make_role, policy


def compare(base_doc, cur_doc):
    return analyze_action_changes(
        statements_from_document(base_doc, "inline:p"), statements_from_document(cur_doc, "inline:p")
    )


def new_action_names(result):
    return [e["action"] for e in result["new_actions"]]


def test_detects_newly_added_literal_actions():
    base = policy(allow(["s3:GetObject"], "arn:aws:s3:::example-bucket/*"))
    cur = policy(allow(["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "arn:aws:s3:::example-bucket/*"))
    result = compare(base, cur)
    assert new_action_names(result) == ["s3:DeleteObject", "s3:PutObject"]
    assert result["new_actions"][0]["resources"] == ["arn:aws:s3:::example-bucket/*"]


def test_string_and_list_actions_are_equivalent():
    base = policy(allow("s3:GetObject", "arn:aws:s3:::b/*"))
    cur = policy(allow(["s3:GetObject"], "arn:aws:s3:::b/*"))
    assert detect_action_expansion(make_role(inline={"p": base}), make_role(inline={"p": cur})) == []


def test_action_names_are_case_insensitive():
    base = policy(allow("S3:GetObject"))
    cur = policy(allow("s3:getobject"))
    assert compare(base, cur)["new_actions"] == []


def test_new_action_in_deny_statement_is_not_expansion():
    base = policy(allow("s3:GetObject"))
    cur = policy(allow("s3:GetObject"), deny("s3:DeleteObject"))
    result = compare(base, cur)
    assert result["new_actions"] == []
    assert result["added_deny_actions"] == ["s3:DeleteObject"]
    assert detect_action_expansion(make_role(inline={"p": base}), make_role(inline={"p": cur})) == []


def test_action_covered_by_baseline_wildcard_is_not_new():
    assert compare(policy(allow("s3:*")), policy(allow("s3:GetObject")))["new_actions"] == []
    assert compare(policy(allow("s3:Get*")), policy(allow("s3:GetObject")))["new_actions"] == []
    assert compare(policy(allow("*")), policy(allow("iam:PassRole")))["new_actions"] == []


def test_new_wildcard_action_is_reported_as_heuristic():
    base = make_role(inline={"p": policy(allow("s3:GetObject"))})
    cur = make_role(inline={"p": policy(allow("s3:Get*"))})
    [draft] = detect_action_expansion(base, cur)
    assert [e["action"] for e in draft["evidence"]["new_actions"]] == ["s3:Get*"]
    assert draft["analysis_method"] == "heuristic"
    assert draft["confidence"] == "medium"
    assert "wildcard_action" in {f["id"] for f in draft["factors"]}


def test_service_wildcard_replacing_narrower_wildcard_is_expansion():
    assert action_covers("s3:Get*", "s3:*") == NO
    result = compare(policy(allow("s3:Get*")), policy(allow("s3:*")))
    assert new_action_names(result) == ["s3:*"]


def test_undecidable_wildcards_require_review():
    assert action_covers("s3:Get*Object", "s3:G*") == UNKNOWN
    result = compare(policy(allow("s3:Get*Object")), policy(allow("s3:G*")))
    assert result["new_actions"] == []
    assert [e["action"] for e in result["actions_requiring_review"]] == ["s3:G*"]


def test_full_admin_grant_is_flagged():
    base = make_role(inline={"p": policy(allow("s3:GetObject"))})
    cur = make_role(inline={"p": policy(allow("s3:GetObject"), allow("*"))})
    [draft] = detect_action_expansion(base, cur)
    ids = {f["id"] for f in draft["factors"]}
    assert {"action_expansion", "full_admin_grant", "wildcard_resource", "privilege_escalation_action"} <= ids


def test_multiple_statements_and_policies_report_sources():
    base = make_role(inline={"a": policy(allow("s3:GetObject"))})
    cur = make_role(
        inline={"a": policy(allow("s3:GetObject"))},
        managed=[("Extra", policy(allow("sqs:SendMessage"), allow("sns:Publish")))],
    )
    [draft] = detect_action_expansion(base, cur)
    sources = {e["action"]: e["granted_by"] for e in draft["evidence"]["new_actions"]}
    assert sources == {"sns:Publish": ["managed:Extra"], "sqs:SendMessage": ["managed:Extra"]}
    assert draft["analysis_method"] == "deterministic"


def test_new_action_blocked_by_unconditional_deny_is_offset_not_scored():
    base = policy(allow("s3:GetObject"))
    cur = policy(allow(["s3:GetObject", "s3:DeleteObject"]), deny("s3:Delete*"))
    result = compare(base, cur)
    assert result["new_actions"] == []
    assert [e["action"] for e in result["new_actions_offset_by_deny"]] == ["s3:DeleteObject"]
    [draft] = detect_action_expansion(make_role(inline={"p": base}), make_role(inline={"p": cur}))
    assert draft["classification"] == "configuration_change"
    assert "action_expansion" not in {f["id"] for f in draft["factors"]}


def test_conditional_deny_does_not_offset():
    cur = policy(allow(["s3:DeleteObject"]), deny("s3:Delete*", condition={"Bool": {"aws:SecureTransport": "false"}}))
    result = compare(policy(allow("s3:GetObject")), cur)
    assert new_action_names(result) == ["s3:DeleteObject"]


def test_removed_deny_is_reported_as_restrictive_control_removed():
    base = make_role(inline={"p": policy(allow("backup:*"), deny(["backup:DeleteRecoveryPoint", "backup:DeleteBackupVault"]))})
    cur = make_role(inline={"p": policy(allow("backup:*"), deny("backup:DeleteBackupVault"))})
    [draft] = detect_action_expansion(base, cur)
    assert draft["classification"] == "restrictive_control_removed"
    [removed] = draft["evidence"]["removed_deny_restrictions"]
    assert removed["no_longer_denied"] == ["backup:DeleteRecoveryPoint"]


def test_new_not_action_statement_is_flagged_for_review():
    base = make_role(inline={"p": policy(allow("s3:GetObject"))})
    cur = make_role(inline={"p": policy(allow("s3:GetObject"), {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})})
    [draft] = detect_action_expansion(base, cur)
    assert "not_action_or_not_resource" in {f["id"] for f in draft["factors"]}
    assert draft["analysis_method"] == "heuristic"


def test_managed_policy_version_change_is_analyzed():
    base = make_role(managed=[("Deploy", policy(allow("cloudformation:CreateStack")))])
    cur = make_role(managed=[("Deploy", policy(allow(["cloudformation:CreateStack", "iam:PassRole"])))])
    [draft] = detect_action_expansion(base, cur)
    assert [e["action"] for e in draft["evidence"]["new_actions"]] == ["iam:PassRole"]
    assert "privilege_escalation_action" in {f["id"] for f in draft["factors"]}


def test_empty_policy_documents_produce_no_findings():
    empty = policy()
    assert detect_action_expansion(make_role(inline={"p": empty}), make_role(inline={"p": empty})) == []
    assert detect_action_expansion(make_role(), make_role()) == []


def test_gaps_lower_confidence():
    base = make_role(inline={"p": policy(allow("s3:GetObject"))})
    cur = make_role(inline={"p": policy(allow(["s3:GetObject", "s3:PutObject"]))})
    [draft] = detect_action_expansion(base, cur, [], ["Managed policy 'X' document is access_denied."])
    assert draft["confidence"] == "low"


def test_action_covers_helper():
    assert action_covers("*", "ec2:RunInstances") == YES
    assert action_covers("ec2:Describe*", "ec2:DescribeInstances") == YES
    assert action_covers("ec2:Describe*", "ec2:RunInstances") == NO
    assert action_covers("ec2:DescribeInstances", "ec2:Describe*") == NO
