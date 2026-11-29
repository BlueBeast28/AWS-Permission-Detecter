import json
from urllib.parse import quote

import pytest

from common.errors import PolicyParseError
from common.policy import canonical_json, normalize_policy_document, stable_hash


def test_strings_become_sorted_lists_and_prefix_lowercased():
    doc = normalize_policy_document(
        {"Version": "2012-10-17", "Statement": {"Effect": "allow", "Action": "S3:GetObject", "Resource": "arn:aws:s3:::b/*"}}
    )
    assert doc["Statement"] == [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::b/*"]}]


def test_url_encoded_and_json_string_documents_are_parsed():
    raw = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    assert normalize_policy_document(quote(json.dumps(raw))) == normalize_policy_document(json.dumps(raw))


def test_duplicate_actions_and_statements_are_removed():
    stmt = {"Effect": "Allow", "Action": ["s3:GetObject", "s3:getobject", "s3:GetObject"], "Resource": "*"}
    doc = normalize_policy_document({"Statement": [stmt, dict(stmt)]})
    assert doc["Statement"] == [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["*"]}]


def test_statement_order_does_not_change_hash():
    a = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
    b = {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}
    assert stable_hash(normalize_policy_document({"Statement": [a, b]})) == stable_hash(
        normalize_policy_document({"Statement": [b, a]})
    )


def test_condition_booleans_and_numbers_become_strings():
    doc = normalize_policy_document(
        {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*",
                        "Condition": {"Bool": {"aws:SecureTransport": True}, "NumericLessThan": {"s3:max-keys": 10}}}]}
    )
    assert doc["Statement"][0]["Condition"] == {
        "Bool": {"aws:SecureTransport": ["true"]},
        "NumericLessThan": {"s3:max-keys": ["10"]},
    }


def test_empty_statement_list_is_valid():
    assert normalize_policy_document({"Version": "2012-10-17", "Statement": []}) == {"Version": "2012-10-17", "Statement": []}


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "{not json",
        "[]",
        {"Version": "2012-10-17"},
        {"Statement": "nope"},
        {"Statement": ["not an object"]},
        {"Statement": [{"Action": "s3:*", "Resource": "*"}]},
        {"Statement": [{"Effect": "Maybe", "Action": "s3:*"}]},
        {"Statement": [{"Effect": "Allow", "Resource": "*"}]},
        {"Statement": [{"Effect": "Allow", "Action": "s3:*", "NotAction": "iam:*"}]},
        {"Statement": [{"Effect": "Allow", "Action": [1, 2]}]},
        {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Unexpected": 1}]},
        {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "someone"}]},
        {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Condition": "x"}]},
        42,
    ],
)
def test_malformed_documents_raise(raw):
    with pytest.raises(PolicyParseError):
        normalize_policy_document(raw)


def test_canonical_json_is_key_sorted():
    assert canonical_json({"b": 1, "a": [2, 1]}) == '{"a":[2,1],"b":1}'
