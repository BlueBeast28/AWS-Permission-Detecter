"""CLI contract tests: one JSON document on stdout and documented exit codes."""

import json

import main as engine_main


def run(capsys, monkeypatch, data_dir, *args):
    monkeypatch.setenv("DATA_DIR", str(data_dir))
    monkeypatch.setenv("APP_MODE", "demo")
    code = engine_main.main(list(args))
    out = capsys.readouterr().out
    return code, json.loads(out)


def test_demo_then_list_and_compare(capsys, monkeypatch, data_dir):
    code, payload = run(capsys, monkeypatch, data_dir, "demo")
    assert code == 0 and payload["ok"] and payload["data"]["status"] == "seeded"
    code, payload = run(capsys, monkeypatch, data_dir, "demo")
    assert payload["data"]["status"] == "already_seeded"

    code, payload = run(capsys, monkeypatch, data_dir, "snapshots")
    current, baseline = payload["data"]["snapshots"]
    code, payload = run(capsys, monkeypatch, data_dir, "compare", "--baseline", baseline["snapshot_id"], "--current", current["snapshot_id"])
    assert code == 0 and payload["data"]["report_type"] == "comparison"


def test_collect_in_demo_mode_creates_snapshot_and_reports(capsys, monkeypatch, data_dir):
    code, payload = run(capsys, monkeypatch, data_dir, "collect", "--mode", "demo", "--label", "test run")
    assert code == 0
    assert payload["data"]["snapshot"]["source"] == "demo"
    assert payload["data"]["analysis_report"]["report_type"] == "analysis"
    assert payload["data"]["comparison_report"] is None


def test_usage_error_is_json_with_exit_2(capsys, monkeypatch, data_dir):
    monkeypatch.setenv("DATA_DIR", str(data_dir))
    try:
        engine_main.main(["compare", "--baseline", "x"])
    except SystemExit as exc:
        assert exc.code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["error"]["code"] == "USAGE_ERROR"


def test_invalid_and_missing_snapshot_ids(capsys, monkeypatch, data_dir):
    code, payload = run(capsys, monkeypatch, data_dir, "analyze", "--snapshot", "../../etc/passwd")
    assert code == 4 and payload["error"]["code"] == "VALIDATION_ERROR"
    code, payload = run(capsys, monkeypatch, data_dir, "analyze", "--snapshot", "snap-20260101T000000Z-abcdef12")
    assert code == 3 and payload["error"]["code"] == "NOT_FOUND"


def test_health_and_scoring_model(capsys, monkeypatch, data_dir):
    code, payload = run(capsys, monkeypatch, data_dir, "health")
    assert code == 0 and payload["data"]["data_dir_writable"] is True
    code, payload = run(capsys, monkeypatch, data_dir, "scoring-model")
    assert any(f["id"] == "full_admin_grant" for f in payload["data"]["factors"])


def test_invalid_threshold_configuration(capsys, monkeypatch, data_dir):
    monkeypatch.setenv("RISK_THRESHOLD_HIGH", "95")
    code, payload = run(capsys, monkeypatch, data_dir, "health")
    assert code == 2 and payload["error"]["code"] == "CONFIG_ERROR"
