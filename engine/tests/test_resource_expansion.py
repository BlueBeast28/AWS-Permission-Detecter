from common.arn import NO, UNKNOWN, YES, resource_covers
from detection.resource_expansion import detect_resource_expansion
from tests.conftest import allow, deny, make_role, policy

BUCKET = "arn:aws:s3:::example-bucket"


def run(base_doc, cur_doc):
    return detect_resource_expansion(make_role(inline={"p": base_doc}), make_role(inline={"p": cur_doc}))


def expansion_kinds(drafts):
    [draft] = [d for d in drafts if d["finding_type"] == "resource_expansion"]
    return {e["resource"]: e["kind"] for e in draft["evidence"]["expansions"]}


def test_object_prefix_to_bucket_wide_is_broadened():
    drafts = run(policy(allow("s3:GetObject", f"{BUCKET}/reports/*")), policy(allow("s3:GetObject", f"{BUCKET}/*")))
    assert expansion_kinds(drafts) == {f"{BUCKET}/*": "broadened"}
    assert drafts[0]["analysis_method"] == "deterministic"


def test_specific_resource_to_star_is_all_resources():
    drafts = run(policy(allow("s3:GetObject", f"{BUCKET}/a.txt")), policy(allow("s3:GetObject", "*")))
    assert expansion_kinds(drafts) == {"*": "all_resources"}
    assert "wildcard_resource" in {f["id"] for f in drafts[0]["factors"]}


def test_additional_unrelated_resource():
    drafts = run(
        policy(allow("s3:GetObject", f"{BUCKET}/*")),
        policy(allow("s3:GetObject", [f"{BUCKET}/*", "arn:aws:s3:::other-bucket/*"])),
    )
    assert expansion_kinds(drafts) == {"arn:aws:s3:::other-bucket/*": "additional_resource"}


def test_narrowing_produces_no_finding():
    assert run(policy(allow("s3:GetObject", f"{BUCKET}/*")), policy(allow("s3:GetObject", f"{BUCKET}/reports/*"))) == []


def test_policy_variables_are_uncertain():
    drafts = run(
        policy(allow("s3:GetObject", f"{BUCKET}/home/alice/*")),
        policy(allow("s3:GetObject", f"{BUCKET}/home/${{aws:username}}/*")),
    )
    assert expansion_kinds(drafts) == {f"{BUCKET}/home/${{aws:username}}/*": "uncertain"}
    assert drafts[0]["analysis_method"] == "heuristic"
    assert drafts[0]["uncertainty"]


def test_non_arn_wildcard_patterns_are_uncertain():
    drafts = run(policy(allow("s3:GetObject", f"{BUCKET}/a")), policy(allow("s3:GetObject", "example-*")))
    assert expansion_kinds(drafts) == {"example-*": "uncertain"}


def test_deny_statement_resource_changes_are_ignored():
    base = policy(allow("s3:GetObject", f"{BUCKET}/*"), deny("s3:GetObject", f"{BUCKET}/secret/*"))
    cur = policy(allow("s3:GetObject", f"{BUCKET}/*"), deny("s3:GetObject", "*"))
    assert run(base, cur) == []


def test_new_actions_are_left_to_action_expansion():
    assert run(policy(allow("s3:GetObject", f"{BUCKET}/*")), policy(allow(["s3:GetObject", "s3:PutObject"], f"{BUCKET}/*"))) == []


def test_multiple_statements_are_combined():
    base = policy(allow("s3:GetObject", f"{BUCKET}/a/*"), allow("s3:GetObject", f"{BUCKET}/b/*"))
    cur = policy(allow("s3:GetObject", f"{BUCKET}/a/*"), allow("s3:GetObject", f"{BUCKET}/b/*"))
    assert run(base, cur) == []


def test_condition_removal_is_detected():
    cond = {"StringLike": {"s3:prefix": "reports/*"}}
    drafts = run(policy(allow("s3:ListBucket", BUCKET, cond)), policy(allow("s3:ListBucket", BUCKET)))
    [draft] = drafts
    assert draft["finding_type"] == "permission_condition_removed"
    assert {"condition_removed", "restrictive_control_removed"} <= {f["id"] for f in draft["factors"]}


def test_new_not_resource_statement_is_flagged():
    cur = policy(allow("s3:GetObject", f"{BUCKET}/*"), {"Effect": "Allow", "Action": "s3:GetObject", "NotResource": f"{BUCKET}/secret/*"})
    drafts = run(policy(allow("s3:GetObject", f"{BUCKET}/*")), cur)
    assert drafts[0]["evidence"]["new_not_resource_statements"]


def test_resource_covers_compares_arn_fields():
    assert resource_covers("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/key") == YES
    assert resource_covers("arn:aws:dynamodb:us-east-1:123456789012:table/*",
                           "arn:aws:dynamodb:us-west-2:123456789012:table/orders") == NO
    assert resource_covers("arn:aws:dynamodb:*:123456789012:table/orders",
                           "arn:aws:dynamodb:us-*:123456789012:table/orders") == YES
    assert resource_covers("arn:aws:s3:::bucket/a*", "arn:aws:s3:::bucket/*") == NO
    assert resource_covers("arn:aws:s3:::bucket/a*b", "arn:aws:s3:::bucket/a*") == UNKNOWN
    assert resource_covers("arn:aws:s3:::bucket", "arn:aws:s3:::bucket-two") == NO
