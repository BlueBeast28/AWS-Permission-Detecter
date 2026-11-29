"""IAM Drift Auditor engine command-line interface.

Usage (run from the engine/ directory or with the path to this file):

  python main.py collect [--mode live|demo] [--label TEXT] [--profile NAME] [--region REGION]
  python main.py snapshots
  python main.py show-snapshot --snapshot SNAPSHOT_ID
  python main.py compare --baseline SNAPSHOT_ID --current SNAPSHOT_ID
  python main.py analyze --snapshot SNAPSHOT_ID
  python main.py demo [--force]
  python main.py test-connection [--profile NAME] [--region REGION]
  python main.py health
  python main.py scoring-model

stdout carries exactly one JSON document:
  {"ok": true,  "command": "...", "data": {...}}
  {"ok": false, "command": "...", "error": {"code": "...", "message": "...", "details": {...}}}
Logs go to stderr. Exit codes: 0 success, 1 internal error, 2 usage or
configuration error, 3 not found, 4 validation error, 5 AWS credentials or
access denied, 6 other AWS API error, 7 storage error.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import importlib.util
import json
import logging
import platform
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from analysis import analyze_snapshot, compare_snapshots  # noqa: E402
from common.errors import AuditorError, ConfigError  # noqa: E402
from common.schemas import SchemaValidator  # noqa: E402
from config import ENGINE_VERSION, SCHEMA_VERSION, Settings, configure_logging, load_settings  # noqa: E402
from risk.scorer import CONFIDENCE_MULTIPLIERS, factor_catalog  # noqa: E402
from snapshots.report_store import ReportStore, report_metadata  # noqa: E402
from snapshots.snapshot_store import SnapshotStore, snapshot_metadata, utc_now, validate_snapshot_id  # noqa: E402

logger = logging.getLogger("engine")


class JsonArgumentParser(argparse.ArgumentParser):
    """Report usage errors as JSON on stdout so callers can always parse the output."""

    def error(self, message):
        emit({"ok": False, "command": None, "error": {"code": "USAGE_ERROR", "message": message, "details": {}}})
        sys.exit(2)


_PRETTY = False


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, indent=2 if _PRETTY else None, ensure_ascii=False) + "\n")
    sys.stdout.flush()


class Engine:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.validator = SchemaValidator(settings.schemas_dir)
        self.snapshots = SnapshotStore(settings.snapshots_dir, self.validator)
        self.reports = ReportStore(settings.reports_dir, self.validator)

    # -- helpers ---------------------------------------------------------

    def _demo_module(self):
        path = self.settings.scripts_dir / "generate_demo_data.py"
        if not path.exists():
            raise ConfigError("Demo data generator not found.", {"path": str(path)})
        spec = importlib.util.spec_from_file_location("generate_demo_data", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def _post_process(self, snapshot: dict, analyze: bool, compare: bool) -> dict:
        result = {"snapshot": snapshot_metadata(snapshot), "analysis_report": None, "comparison_report": None}
        if analyze:
            report = analyze_snapshot(snapshot, self.settings.thresholds)
            result["analysis_report"] = self.reports.save(report)
        if compare:
            previous = self.snapshots.previous_snapshot(snapshot)
            if previous is not None:
                report = compare_snapshots(previous, snapshot, self.settings.thresholds)
                result["comparison_report"] = self.reports.save(report)
        return result

    # -- commands --------------------------------------------------------

    def collect(self, args) -> dict:
        mode = args.mode or self.settings.mode
        if mode == "demo":
            _, inventory = self._demo_module().build_demo_inventories()
            label = args.label or "Demo collection (synthetic data)"
        else:
            from collector.aws_client import create_session
            from collector.iam_roles import collect_iam_inventory

            session = create_session(args.profile or self.settings.aws_profile, args.region or self.settings.aws_region)
            inventory = collect_iam_inventory(
                session, self.settings.aws_max_attempts, args.region or self.settings.aws_region
            )
            label = args.label
        snapshot = self.snapshots.create(inventory, mode, label)
        return self._post_process(snapshot, not args.no_analyze, not args.no_compare)

    def list_snapshots(self, args) -> dict:
        return self.snapshots.list()

    def show_snapshot(self, args) -> dict:
        return self.snapshots.load(validate_snapshot_id(args.snapshot))

    def compare(self, args) -> dict:
        baseline = self.snapshots.load(validate_snapshot_id(args.baseline))
        current = self.snapshots.load(validate_snapshot_id(args.current))
        report = compare_snapshots(baseline, current, self.settings.thresholds)
        self.reports.save(report)
        return report

    def analyze(self, args) -> dict:
        snapshot = self.snapshots.load(validate_snapshot_id(args.snapshot))
        report = analyze_snapshot(snapshot, self.settings.thresholds)
        self.reports.save(report)
        return report

    def demo(self, args) -> dict:
        existing = [s for s in self.snapshots.list()["snapshots"] if s["source"] == "demo"]
        if existing and not args.force:
            return {
                "status": "already_seeded",
                "message": "Demo snapshots already exist. Use --force to add a new demo set (existing files are kept).",
                "demo_snapshots": existing,
                "comparison_report": None,
            }
        baseline_inventory, current_inventory = self._demo_module().build_demo_inventories()
        now = utc_now()
        baseline = self.snapshots.create(
            baseline_inventory, "demo", "Demo baseline (synthetic data)", now - timedelta(days=1)
        )
        current = self.snapshots.create(current_inventory, "demo", "Demo current (synthetic data)", now)
        self.reports.save(analyze_snapshot(baseline, self.settings.thresholds))
        self.reports.save(analyze_snapshot(current, self.settings.thresholds))
        comparison = compare_snapshots(baseline, current, self.settings.thresholds)
        self.reports.save(comparison)
        return {
            "status": "seeded",
            "message": "Synthetic demo snapshots and reports were generated.",
            "demo_snapshots": [snapshot_metadata(current), snapshot_metadata(baseline)],
            "comparison_report": report_metadata(comparison),
        }

    def test_connection(self, args) -> dict:
        from collector.aws_client import client, create_session, error_code, is_access_denied, safe_message

        profile = args.profile or self.settings.aws_profile
        region = args.region or self.settings.aws_region
        result = {
            "status": "failed",
            "profile": profile,
            "region": region,
            "credential_source": None,
            "account_id": None,
            "caller_arn": None,
            "checks": [],
        }
        session = create_session(profile, region)
        credentials = session.get_credentials()
        if credentials is None:
            result["status"] = "no_credentials"
            result["checks"].append(
                {"permission": "credentials", "status": "failed", "error_code": "NoCredentials",
                 "message": "No credentials found by the Boto3 credential provider chain."}
            )
            return result
        result["credential_source"] = credentials.method

        def check(permission, func):
            try:
                value = func()
                result["checks"].append({"permission": permission, "status": "ok", "error_code": None, "message": "Allowed"})
                return value
            except Exception as exc:  # recorded in the result, never hidden
                code = error_code(exc) if hasattr(exc, "response") else type(exc).__name__
                status = "denied" if is_access_denied(exc) else "failed"
                result["checks"].append({"permission": permission, "status": status, "error_code": code, "message": safe_message(exc)})
                return None

        sts = client(session, "sts", self.settings.aws_max_attempts)
        identity = check("sts:GetCallerIdentity", sts.get_caller_identity)
        if identity:
            result["account_id"] = identity.get("Account")
            result["caller_arn"] = identity.get("Arn")
        iam = client(session, "iam", self.settings.aws_max_attempts)
        listing = check("iam:ListRoles", lambda: iam.list_roles(MaxItems=1))
        roles = (listing or {}).get("Roles", [])
        if roles:
            name = roles[0]["RoleName"]
            check("iam:GetRole", lambda: iam.get_role(RoleName=name))
            check("iam:ListAttachedRolePolicies", lambda: iam.list_attached_role_policies(RoleName=name, MaxItems=1))
            check("iam:ListRolePolicies", lambda: iam.list_role_policies(RoleName=name, MaxItems=1))
        statuses = {c["status"] for c in result["checks"]}
        if statuses == {"ok"}:
            result["status"] = "connected"
        elif identity:
            result["status"] = "partial"
        return result

    def health(self, args) -> dict:
        versions = {}
        for module in ("boto3", "botocore", "jsonschema"):
            try:
                versions[module] = importlib.metadata.version(module)
            except importlib.metadata.PackageNotFoundError:
                versions[module] = None
        writable = True
        try:
            self.settings.data_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryFile(dir=self.settings.data_dir):
                pass
        except OSError:
            writable = False
        return {
            "status": "ok" if writable and all(versions.values()) else "degraded",
            "engine_version": ENGINE_VERSION,
            "schema_version": SCHEMA_VERSION,
            "python_version": platform.python_version(),
            "dependencies": versions,
            "data_dir_writable": writable,
            "mode": self.settings.mode,
        }

    def scoring_model(self, args) -> dict:
        return {
            "factors": factor_catalog(),
            "confidence_multipliers": CONFIDENCE_MULTIPLIERS,
            "thresholds": self.settings.thresholds.as_dict(),
            "formula": "score = round_half_up(min(sum(factor points), 100) * confidence multiplier)",
            "disclaimer": "A prioritization heuristic for this tool, not an industry-standard or validated risk measurement.",
        }


def build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(prog="main.py", description="IAM Drift Auditor engine")
    parser.add_argument("--data-dir", help="Override DATA_DIR (snapshots and reports location).")
    parser.add_argument("--pretty", action="store_true", help="Indent JSON output.")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=JsonArgumentParser)

    collect = sub.add_parser("collect", help="Collect IAM configuration and save a new snapshot.")
    collect.add_argument("--mode", choices=["live", "demo"], help="Defaults to APP_MODE.")
    collect.add_argument("--label", help="Optional label (max 80 characters).")
    collect.add_argument("--profile", help="AWS CLI profile name (defaults to AWS_PROFILE).")
    collect.add_argument("--region", help="AWS region for STS (defaults to AWS_REGION).")
    collect.add_argument("--no-analyze", action="store_true", help="Skip posture analysis of the new snapshot.")
    collect.add_argument("--no-compare", action="store_true", help="Skip comparison with the previous snapshot.")

    sub.add_parser("snapshots", help="List saved snapshots.")

    show = sub.add_parser("show-snapshot", help="Print one snapshot.")
    show.add_argument("--snapshot", required=True)

    compare = sub.add_parser("compare", help="Compare two snapshots and save a findings report.")
    compare.add_argument("--baseline", required=True)
    compare.add_argument("--current", required=True)

    analyze = sub.add_parser("analyze", help="Analyze one snapshot for risky configuration.")
    analyze.add_argument("--snapshot", required=True)

    demo = sub.add_parser("demo", help="Generate synthetic demo snapshots and reports.")
    demo.add_argument("--force", action="store_true", help="Add a new demo set even if one exists.")

    test = sub.add_parser("test-connection", help="Test AWS credentials and read-only IAM access.")
    test.add_argument("--profile")
    test.add_argument("--region")

    sub.add_parser("health", help="Report engine and dependency health.")
    sub.add_parser("scoring-model", help="Print the risk scoring factors and thresholds.")
    return parser


COMMANDS = {
    "collect": Engine.collect,
    "snapshots": Engine.list_snapshots,
    "show-snapshot": Engine.show_snapshot,
    "compare": Engine.compare,
    "analyze": Engine.analyze,
    "demo": Engine.demo,
    "test-connection": Engine.test_connection,
    "health": Engine.health,
    "scoring-model": Engine.scoring_model,
}


def main(argv: list[str] | None = None) -> int:
    global _PRETTY
    args = build_parser().parse_args(argv)
    _PRETTY = args.pretty
    command = args.command
    try:
        settings = load_settings({"data_dir": args.data_dir})
        configure_logging(settings.log_level)
        engine = Engine(settings)
        data = COMMANDS[command](engine, args)
        emit({"ok": True, "command": command, "data": data})
        return 0
    except AuditorError as exc:
        logger.error("%s: %s", exc.code, exc.message)
        emit({"ok": False, "command": command, "error": exc.to_dict()})
        return exc.exit_code
    except KeyboardInterrupt:
        emit({"ok": False, "command": command, "error": {"code": "INTERRUPTED", "message": "Interrupted.", "details": {}}})
        return 130
    except Exception:  # last-resort handler: log details to stderr, keep stdout clean JSON
        logger.exception("Unexpected engine error")
        emit(
            {
                "ok": False,
                "command": command,
                "error": {"code": "INTERNAL_ERROR", "message": "Unexpected engine error. See engine logs.", "details": {}},
            }
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
