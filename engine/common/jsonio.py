"""Safe JSON file reading and atomic writing."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from common.errors import NotFoundError, StorageError, ValidationError


def read_json(path: Path) -> object:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise NotFoundError(f"File not found: {path.name}") from exc
    except json.JSONDecodeError as exc:
        raise ValidationError(
            f"File is not valid JSON: {path.name}",
            {"line": exc.lineno, "column": exc.colno, "error": exc.msg},
        ) from exc
    except PermissionError as exc:
        raise StorageError(f"Permission denied reading {path.name}") from exc
    except OSError as exc:
        raise StorageError(f"Could not read {path.name}: {exc.strerror}") from exc


def write_json_atomic(path: Path, data: object, *, overwrite: bool) -> None:
    """Write JSON to a temp file in the same directory, fsync it, then move it into place.

    With overwrite=False the call fails if the target already exists, so a
    snapshot can never be replaced silently. The existence check and the
    rename are separate steps; for a single-user local tool this window is
    acceptable, and snapshot IDs carry a random suffix to avoid collisions.
    """
    path = Path(path)
    directory = path.parent
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise StorageError(f"Could not create directory {directory}: {exc.strerror}") from exc

    if not overwrite and path.exists():
        raise StorageError(f"Refusing to overwrite existing file {path.name}.")

    payload = json.dumps(data, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if not overwrite and path.exists():
            raise StorageError(f"Refusing to overwrite existing file {path.name}.")
        os.replace(tmp_name, path)
    except PermissionError as exc:
        raise StorageError(f"Permission denied writing {path.name}") from exc
    except OSError as exc:
        raise StorageError(f"Could not write {path.name}: {exc.strerror}") from exc
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
