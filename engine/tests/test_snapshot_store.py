from datetime import datetime, timedelta, timezone

import pytest

from common.errors import NotFoundError, SnapshotConflictError, ValidationError
from snapshots.snapshot_store import SnapshotStore, config_hash
from tests.conftest import allow, make_inventory, make_role, policy


@pytest.fixture
def store(data_dir, validator):
    return SnapshotStore(data_dir / "snapshots", validator)


def inventory():
    return make_inventory([make_role("b-role", inline={"p": policy(allow("s3:GetObject"))}), make_role("a-role")])


def test_create_and_load_round_trip(store):
    snapshot = store.create(inventory(), "live", "Nightly run")
    loaded = store.load(snapshot["snapshot_id"])
    assert loaded == snapshot
    assert loaded["role_count"] == 2
    assert [r["role_name"] for r in loaded["roles"]] == ["a-role", "b-role"]
    assert loaded["status"] == "complete"
    assert len(loaded["config_hash"]) == 64


def test_config_hash_is_stable_and_ignores_last_used():
    roles = inventory()["roles"]
    reordered = list(reversed(roles))
    assert config_hash(roles) == config_hash(reordered)
    changed = [dict(r) for r in roles]
    changed[0]["last_used"] = {"status": "used", "last_used_date": "2026-10-01T00:00:00Z", "region": "eu-west-1"}
    assert config_hash(roles) == config_hash(changed)
    changed[0]["max_session_duration"] = 7200
    assert config_hash(roles) != config_hash(changed)


def test_snapshots_are_never_overwritten(store):
    snapshot = store.create(inventory(), "live")
    with pytest.raises(SnapshotConflictError):
        store.save(snapshot)


def test_invalid_snapshot_ids_are_rejected(store):
    for bad in ["../../etc/passwd", "snap-1", "snap-20261028T000000Z-ZZZZZZZZ", "", "snap-20261028T000000Z-abcdef12/../x"]:
        with pytest.raises(ValidationError):
            store.load(bad)


def test_missing_snapshot_raises_not_found(store):
    with pytest.raises(NotFoundError):
        store.load("snap-20260101T000000Z-abcdef12")


def test_invalid_json_file_is_reported(store, data_dir):
    bad_id = "snap-20260101T000000Z-0badf11e"
    (data_dir / "snapshots" / f"{bad_id}.json").write_text("{ not json", encoding="utf-8")
    with pytest.raises(ValidationError):
        store.load(bad_id)
    listing = store.list()
    assert listing["snapshots"] == []
    assert listing["invalid"][0]["snapshot_id"] == bad_id


def test_schema_invalid_data_is_rejected_before_saving(store, data_dir):
    snapshot = store.build_snapshot(inventory(), "live")
    snapshot["roles"][0]["arn"] = "not-an-arn"
    snapshot["config_hash"] = config_hash(snapshot["roles"])
    with pytest.raises(ValidationError):
        store.save(snapshot)
    assert list((data_dir / "snapshots").glob("*.json")) == []


def test_tampered_hash_is_rejected(store):
    snapshot = store.build_snapshot(inventory(), "live")
    snapshot["config_hash"] = "0" * 64
    with pytest.raises(ValidationError):
        store.save(snapshot)


def test_invalid_source_and_label(store):
    with pytest.raises(ValidationError):
        store.build_snapshot(inventory(), "prod")
    with pytest.raises(ValidationError):
        store.build_snapshot(inventory(), "live", "<script>alert(1)</script>")


def test_collection_errors_mark_snapshot_partial(store):
    errors = [{"operation": "GetPolicyVersion", "error_code": "AccessDenied", "message": "denied",
               "role_name": "a-role", "missing_permission": "iam:GetPolicyVersion"}]
    snapshot = store.create(make_inventory([make_role("a-role")], errors=errors), "live")
    assert snapshot["status"] == "partial"


def test_list_is_newest_first_and_previous_matches_source_and_account(store):
    now = datetime(2026, 10, 1, tzinfo=timezone.utc)
    first = store.create(inventory(), "live", created_at=now - timedelta(days=2))
    demo = store.create(inventory(), "demo", created_at=now - timedelta(days=1))
    other_account = store.create(make_inventory([make_role("x")], account_id="999999999999"), "live", created_at=now - timedelta(hours=1))
    latest = store.create(inventory(), "live", created_at=now)
    listing = store.list()["snapshots"]
    assert [s["snapshot_id"] for s in listing] == [
        latest["snapshot_id"], other_account["snapshot_id"], demo["snapshot_id"], first["snapshot_id"]
    ]
    assert store.previous_snapshot(latest)["snapshot_id"] == first["snapshot_id"]
    assert store.previous_snapshot(first) is None


def test_atomic_write_leaves_no_temp_files(store, data_dir):
    store.create(inventory(), "live")
    assert [p.name for p in (data_dir / "snapshots").iterdir() if p.name.endswith(".tmp")] == []
