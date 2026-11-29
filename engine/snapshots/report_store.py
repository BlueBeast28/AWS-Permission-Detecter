"""Storage for findings reports (data/reports/<report_id>.json).

Reports are derived from snapshots and are reproducible, so re-running the
same comparison replaces the earlier report with the same deterministic ID.
"""

from __future__ import annotations

import re
from pathlib import Path

from common.errors import NotFoundError, ValidationError
from common.jsonio import read_json, write_json_atomic
from common.schemas import SchemaValidator

REPORT_ID_PATTERN = re.compile(r"^rpt-(cmp|ana)-[0-9a-f]{16}$")


def validate_report_id(report_id: str) -> str:
    if not isinstance(report_id, str) or not REPORT_ID_PATTERN.fullmatch(report_id):
        raise ValidationError("Invalid report ID format.", {"expected_pattern": REPORT_ID_PATTERN.pattern})
    return report_id


def report_metadata(report: dict) -> dict:
    return {key: report[key] for key in report if key != "findings"}


class ReportStore:
    def __init__(self, reports_dir: Path, validator: SchemaValidator):
        self.dir = Path(reports_dir)
        self.validator = validator

    def _path(self, report_id: str) -> Path:
        validate_report_id(report_id)
        path = (self.dir / f"{report_id}.json").resolve()
        if path.parent != self.dir.resolve():
            raise ValidationError("Report path escapes the reports directory.")
        return path

    def save(self, report: dict) -> dict:
        self.validator.validate(report, "report")
        write_json_atomic(self._path(report["report_id"]), report, overwrite=True)
        return report_metadata(report)

    def load(self, report_id: str) -> dict:
        path = self._path(report_id)
        if not path.exists():
            raise NotFoundError("Report not found.", {"report_id": report_id})
        data = read_json(path)
        self.validator.validate(data, "report")
        return data
