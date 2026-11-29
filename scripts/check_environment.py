"""Check that the local environment can run IAM Drift Auditor.

  python scripts/check_environment.py          # human-readable table
  python scripts/check_environment.py --json   # machine-readable output

The script never prints credential values. For AWS it only reports whether
Boto3's credential provider chain found credentials and which source type
(for example 'shared-credentials-file', 'sso', 'env', 'iam-role') it used.
Exit code 0 when every required check passes, 1 otherwise. AWS credentials
are optional because demo mode does not need them.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def check(name: str, ok: bool, detail: str, required: bool = True) -> dict:
    return {"check": name, "status": "ok" if ok else ("fail" if required else "warn"), "detail": detail, "required": required}


def python_version() -> dict:
    ok = sys.version_info >= (3, 10)
    return check("Python >= 3.10 (3.11 recommended)", ok, sys.version.split()[0])


def python_package(name: str, required: bool = True) -> dict:
    try:
        return check(f"Python package {name}", True, importlib.metadata.version(name), required)
    except importlib.metadata.PackageNotFoundError:
        return check(f"Python package {name}", False, "not installed (pip install -r engine/requirements.txt)", required)


def command_version(command: str, minimum_major: int | None = None) -> dict:
    path = shutil.which(command)
    if path is None:
        return check(f"{command} on PATH", False, "not found")
    try:
        output = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15, check=False)
        version = (output.stdout or output.stderr).strip().splitlines()[0]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return check(f"{command} on PATH", False, f"could not run: {exc}")
    ok = True
    if minimum_major is not None:
        try:
            ok = int(version.lstrip("v").split(".")[0]) >= minimum_major
        except ValueError:
            ok = False
    label = f"{command} >= {minimum_major}" if minimum_major else command
    return check(label, ok, version)


def writable_dir(path: Path) -> dict:
    try:
        path.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=path):
            pass
        return check(f"Writable {path.relative_to(ROOT)}", True, str(path))
    except OSError as exc:
        return check(f"Writable {path}", False, exc.strerror or str(exc))


def file_exists(relative: str, required: bool) -> dict:
    path = ROOT / relative
    hint = "present" if path.exists() else "missing"
    return check(f"{relative}", path.exists(), hint, required)


def aws_credentials() -> dict:
    try:
        import boto3

        session = boto3.Session(profile_name=os.environ.get("AWS_PROFILE") or None)
        credentials = session.get_credentials()
    except Exception as exc:  # profile errors and missing boto3 are reported, not raised
        return check("AWS credentials (live mode only)", False, f"{type(exc).__name__}: {exc}", required=False)
    if credentials is None:
        return check("AWS credentials (live mode only)", False, "none found; demo mode still works", required=False)
    return check("AWS credentials (live mode only)", True, f"found via {credentials.method}", required=False)


def run_checks() -> list[dict]:
    return [
        python_version(),
        python_package("boto3"),
        python_package("botocore"),
        python_package("jsonschema"),
        python_package("pytest", required=False),
        command_version("node", 18),
        command_version("npm"),
        writable_dir(ROOT / "data" / "snapshots"),
        writable_dir(ROOT / "data" / "reports"),
        file_exists("shared/schemas/snapshot.schema.json", True),
        file_exists("backend/node_modules", False),
        file_exists("frontend/node_modules", False),
        file_exists("backend/.env", False),
        file_exists("frontend/.env", False),
        aws_credentials(),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the IAM Drift Auditor environment.")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of a table.")
    args = parser.parse_args(argv)
    results = run_checks()
    failed = [r for r in results if r["status"] == "fail"]
    if args.json:
        print(json.dumps({"ok": not failed, "checks": results}, indent=2))
    else:
        width = max(len(r["check"]) for r in results)
        for r in results:
            marker = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}[r["status"]]
            print(f"[{marker}] {r['check'].ljust(width)}  {r['detail']}")
        print()
        print("All required checks passed." if not failed else f"{len(failed)} required check(s) failed.")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
