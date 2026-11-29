"""End-to-end analysis on the synthetic demo data, validated against the shared schemas."""

import importlib.util
from datetime import datetime, timedelta, timezone

import pytest

from analysis import analyze_snapshot, compare_snapshots
from common.errors import ValidationError
from config import PROJECT_ROOT, RiskThresholds
from snapshots.snapshot_store import SnapshotStore


def load_demo():
    spec = importlib.util.spec_from_file_location("generate_demo_data", PROJECT_ROOT / "scripts" / "generate_demo_data.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_demo_inventories()


@pytest.fixture
def demo_pair(data_dir, validator):
    store = SnapshotStore(data_dir / "snapshots", validator)
    base_inv, cur_inv = load_demo()
    now = datetime(2026, 10, 1, tzinfo=timezone.utc)
    baseline = store.create(base_inv, "demo", created_at=now - timedelta(days=1))
    current = store.create(cur_inv, "demo", created_at=now)
    return baseline, current


def test_demo_comparison_matches_schema_and_covers_scenarios(demo_pair, validator):
    baseline, current = demo_pair
    report = compare_snapshots(baseline, current, RiskThresholds())
    validator.validate(report, "report")
    types = {(f["role_name"], f["finding_type"]) for f in report["findings"]}
    expected = {
        ("app-data-processor", "action_expansion"),
        ("app-data-processor", "resource_expansion"),
        ("app-data-processor", "permission_condition_removed"),
        ("analytics-readonly", "managed_policy_attached"),
        ("ci-deploy-role", "trust_policy_change"),
        ("ci-deploy-role", "managed_policy_version_changed"),
        ("legacy-batch-role", "role_deleted"),
        ("partner-integration-role", "role_created"),
        ("support-audit-role", "permissions_boundary_change"),
        ("vendor-access-role", "trust_policy_change"),
        ("backup-operator", "action_expansion"),
        ("reporting-role", "role_metadata_change"),
        ("reporting-role", "max_session_duration_change"),
        ("web-server-instance", "analysis_gap"),
    }
    assert expected <= types
    assert all(f["source"] == "demo" for f in report["findings"])
    assert all(f["explanation"]["confidence_limitations"].startswith("DEMO DATA") for f in report["findings"])
    scores = [f["risk_score"] for f in report["findings"]]
    assert scores == sorted(scores, reverse=True)
    metadata_finding = next(f for f in report["findings"] if f["finding_type"] == "role_metadata_change")
    assert metadata_finding["severity"] == "informational"


def test_finding_ids_are_deterministic(demo_pair):
    baseline, current = demo_pair
    first = compare_snapshots(baseline, current, RiskThresholds(), detected_at="2026-10-01T00:00:00Z")
    second = compare_snapshots(baseline, current, RiskThresholds(), detected_at="2026-10-01T00:00:00Z")
    assert first == second
    assert len({f["finding_id"] for f in first["findings"]}) == len(first["findings"])


def test_identical_snapshots_produce_no_findings(demo_pair, data_dir, validator):
    baseline, _ = demo_pair
    store = SnapshotStore(data_dir / "snapshots", validator)
    base_inv, _ = load_demo()
    again = store.create(base_inv, "demo")
    assert compare_snapshots(baseline, again, RiskThresholds())["findings"] == []


def test_posture_analysis_matches_schema(demo_pair, validator):
    _, current = demo_pair
    report = analyze_snapshot(current, RiskThresholds())
    validator.validate(report, "report")
    rules = {f["evidence"].get("rule_id") for f in report["findings"]}
    assert {"full_admin", "passrole_any_resource", "unconditioned_cross_account_trust", "constrained_wildcard_trust"} <= rules


def test_comparison_guards(demo_pair, data_dir, validator):
    baseline, current = demo_pair
    with pytest.raises(ValidationError):
        compare_snapshots(current, baseline, RiskThresholds())
    with pytest.raises(ValidationError):
        compare_snapshots(baseline, baseline, RiskThresholds())
    live = dict(current, source="live", snapshot_id="snap-20261001T000001Z-abcdef12")
    with pytest.raises(ValidationError):
        compare_snapshots(baseline, live, RiskThresholds())
