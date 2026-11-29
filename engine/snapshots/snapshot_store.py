"""Snapshot creation, validation, storage and retrieval.

Each snapshot is one file: <snapshots_dir>/<snapshot_id>.json. Snapshot IDs
are validated against a strict pattern before any path is built, which rules
out path traversal. Files are written atomically and never overwritten.
"""

from __future__ import annotations

import copy
import logging
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from common.errors import NotFoundError, SnapshotConflictError, StorageError, ValidationError
from common.jsonio import read_json, write_json_atomic
from common.policy import stable_hash
from common.schemas import SchemaValidator
from config import ENGINE_NAME, ENGINE_VERSION, SCHEMA_VERSION

logger = logging.getLogger(__name__)

SNAPSHOT_ID_PATTERN = re.compile(r"^snap-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")
LABEL_PATTERN = re.compile(r"^[A-Za-z0-9 ._:/()-]{1,80}$")
METADATA_FIELDS = (
    "schema_version",
    "snapshot_id",
    "created_at",
    "source",
    "label",
    "account_id",
    "partition",
    "aws_region",
    "collection_scope",
    "status",
    "config_hash",
    "role_count",
    "collector",
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_snapshot_id(snapshot_id: str) -> str:
    if not isinstance(snapshot_id, str) or not SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id):
        raise ValidationError(
            "Invalid snapshot ID format.",
            {"expected_pattern": SNAPSHOT_ID_PATTERN.pattern},
        )
    return snapshot_id


def new_snapshot_id(created_at: datetime) -> str:
    return f"snap-{created_at.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"


def config_hash(roles: list[dict]) -> str:
    """Hash of configuration only. last_used changes constantly and is excluded."""
    hashed = []
    for role in sorted(roles, key=lambda r: r["arn"]):
        item = {k: v for k, v in role.items() if k != "last_used"}
        hashed.append(item)
    return stable_hash(hashed)


def snapshot_metadata(snapshot: dict) -> dict:
    meta = {key: snapshot.get(key) for key in METADATA_FIELDS}
    meta["collection_error_count"] = len(snapshot.get("collection_errors", []))
    return meta


class SnapshotStore:
    def __init__(self, snapshots_dir: Path, validator: SchemaValidator):
        self.dir = Path(snapshots_dir)
        self.validator = validator

    def _path(self, snapshot_id: str) -> Path:
        validate_snapshot_id(snapshot_id)
        path = (self.dir / f"{snapshot_id}.json").resolve()
        if path.parent != self.dir.resolve():
            raise ValidationError("Snapshot path escapes the snapshot directory.")
        return path

    def build_snapshot(
        self,
        inventory: dict,
        source: str,
        label: str | None = None,
        created_at: datetime | None = None,
    ) -> dict:
        if source not in ("live", "demo"):
            raise ValidationError("Snapshot source must be 'live' or 'demo'.")
        if label is not None:
            label = label.strip() or None
            if label is not None and not LABEL_PATTERN.fullmatch(label):
                raise ValidationError("Snapshot label may contain letters, digits, spaces and ._:/()- (max 80).")
        created = (created_at or utc_now()).astimezone(timezone.utc).replace(microsecond=0)
        roles = sorted(copy.deepcopy(inventory.get("roles", [])), key=lambda r: r["role_name"])
        errors = copy.deepcopy(inventory.get("collection_errors", []))
        return {
            "schema_version": SCHEMA_VERSION,
            "snapshot_id": new_snapshot_id(created),
            "created_at": iso(created),
            "source": source,
            "label": label,
            "account_id": inventory.get("account_id"),
            "partition": inventory.get("partition") or "aws",
            "aws_region": inventory.get("aws_region"),
            "collection_scope": "account-global-iam",
            "status": "partial" if errors else inventory.get("status", "complete"),
            "config_hash": config_hash(roles),
            "role_count": len(roles),
            "collector": {"name": ENGINE_NAME, "version": ENGINE_VERSION},
            "collection_errors": errors,
            "roles": roles,
        }

    def save(self, snapshot: dict) -> dict:
        self.validator.validate(snapshot, "snapshot")
        if config_hash(snapshot["roles"]) != snapshot["config_hash"]:
            raise ValidationError("Snapshot config_hash does not match its roles.")
        path = self._path(snapshot["snapshot_id"])
        if path.exists():
            raise SnapshotConflictError(
                "A snapshot with this ID already exists; snapshots are never overwritten.",
                {"snapshot_id": snapshot["snapshot_id"]},
            )
        write_json_atomic(path, snapshot, overwrite=False)
        logger.info("Saved snapshot %s (%d roles)", snapshot["snapshot_id"], snapshot["role_count"])
        return snapshot_metadata(snapshot)

    def create(self, inventory: dict, source: str, label: str | None = None, created_at: datetime | None = None) -> dict:
        snapshot = self.build_snapshot(inventory, source, label, created_at)
        self.save(snapshot)
        return snapshot

    def load(self, snapshot_id: str) -> dict:
        path = self._path(snapshot_id)
        if not path.exists():
            raise NotFoundError("Snapshot not found.", {"snapshot_id": snapshot_id})
        data = read_json(path)
        if not isinstance(data, dict):
            raise ValidationError("Snapshot file does not contain a JSON object.", {"snapshot_id": snapshot_id})
        self.validator.validate(data, "snapshot")
        if data["snapshot_id"] != snapshot_id:
            raise ValidationError("Snapshot ID inside the file does not match its filename.", {"snapshot_id": snapshot_id})
        return data

    def list(self) -> dict:
        """Metadata for every snapshot, newest first. Invalid files are reported, not hidden."""
        if not self.dir.exists():
            return {"snapshots": [], "invalid": []}
        snapshots, invalid = [], []
        for path in sorted(self.dir.glob("snap-*.json")):
            snapshot_id = path.stem
            if not SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id):
                continue
            try:
                snapshots.append(snapshot_metadata(self.load(snapshot_id)))
            except (ValidationError, StorageError, NotFoundError) as exc:
                invalid.append({"snapshot_id": snapshot_id, "error": exc.message, "details": exc.details})
        snapshots.sort(key=lambda s: (s["created_at"], s["snapshot_id"]), reverse=True)
        return {"snapshots": snapshots, "invalid": invalid}

    def previous_snapshot(self, current: dict) -> dict | None:
        """The newest valid snapshot older than CURRENT with the same source and account."""
        candidates = [
            meta
            for meta in self.list()["snapshots"]
            if meta["snapshot_id"] != current["snapshot_id"]
            and meta["source"] == current["source"]
            and meta["account_id"] == current["account_id"]
            and meta["created_at"] <= current["created_at"]
        ]
        if not candidates:
            return None
        return self.load(candidates[0]["snapshot_id"])
