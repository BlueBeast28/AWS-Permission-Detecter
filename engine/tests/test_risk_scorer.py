import pytest

from common.errors import ConfigError
from config import RiskThresholds
from risk.scorer import FACTORS, score_finding, severity_for

EVIDENCE = {"example": True}


@pytest.mark.parametrize(
    "score,expected",
    [(0, "informational"), (1, "low"), (39, "low"), (40, "medium"), (69, "medium"),
     (70, "high"), (89, "high"), (90, "critical"), (100, "critical")],
)
def test_default_severity_bands(score, expected):
    assert severity_for(score, RiskThresholds()) == expected


def test_custom_thresholds_are_respected():
    thresholds = RiskThresholds(critical=80, high=60, medium=30)
    assert severity_for(30, thresholds) == "medium"
    assert severity_for(80, thresholds) == "critical"
    result = score_finding([{"id": "cross_account_trust"}], thresholds=thresholds, evidence=EVIDENCE)
    assert result["severity"] == "medium"
    assert result["thresholds"] == {"critical": 80, "high": 60, "medium": 30}


def test_invalid_thresholds_raise():
    with pytest.raises(ConfigError):
        RiskThresholds(critical=50, high=60, medium=40).validate()
    with pytest.raises(ConfigError):
        RiskThresholds(critical=101, high=70, medium=40).validate()


def test_points_are_summed_and_explained():
    result = score_finding(
        [{"id": "action_expansion", "detail": "x"}, {"id": "write_or_delete_access", "detail": "y"}], evidence=EVIDENCE
    )
    assert result["score"] == 30
    assert result["severity"] == "low"
    assert result["raw_points"] == 30
    assert [f["id"] for f in result["factors"]] == ["action_expansion", "write_or_delete_access"]
    assert "New allowed actions (+20)" in result["reasoning"]


def test_score_is_capped_at_100():
    ids = ["full_admin_grant", "wildcard_action", "wildcard_resource", "privilege_escalation_action", "sensitive_service"]
    result = score_finding([{"id": i} for i in ids], evidence=EVIDENCE)
    assert result["raw_points"] == 110
    assert result["score"] == 100
    assert result["severity"] == "critical"
    assert "capped at 100" in result["reasoning"]


def test_confidence_multiplier_reduces_score():
    factors = [{"id": "cross_account_trust"}, {"id": "no_trust_conditions"}]
    assert score_finding(factors, "high", evidence=EVIDENCE)["score"] == 45
    assert score_finding(factors, "medium", evidence=EVIDENCE)["score"] == 38
    assert score_finding(factors, "low", evidence=EVIDENCE)["score"] == 32


def test_missing_evidence_forces_low_confidence():
    result = score_finding([{"id": "cross_account_trust"}], "high", evidence=None)
    assert result["confidence"] == "low"
    assert result["score"] == 21
    assert any("No supporting evidence" in u for u in result["uncertainty"])


def test_no_factors_is_informational():
    result = score_finding([], evidence=EVIDENCE)
    assert result["score"] == 0
    assert result["severity"] == "informational"
    assert "No risk-increasing factors" in result["reasoning"]


def test_zero_point_factors_are_informational():
    result = score_finding([{"id": "permission_reduction"}], evidence=EVIDENCE)
    assert (result["score"], result["severity"]) == (0, "informational")


def test_duplicate_factors_count_once():
    result = score_finding([{"id": "action_expansion"}, {"id": "action_expansion"}], evidence=EVIDENCE)
    assert result["raw_points"] == FACTORS["action_expansion"][1]


def test_unknown_factor_and_confidence_raise():
    with pytest.raises(ValueError):
        score_finding([{"id": "not_a_factor"}], evidence=EVIDENCE)
    with pytest.raises(ValueError):
        score_finding([], "certain", evidence=EVIDENCE)


def test_scoring_is_deterministic():
    factors = [{"id": "public_trust_principal"}, {"id": "no_trust_conditions"}]
    assert score_finding(factors, evidence=EVIDENCE) == score_finding(factors, evidence=EVIDENCE)
