"""Runtime configuration for the IAM Drift Auditor engine.

All settings come from environment variables (the same names used by the
backend and docker-compose) and can be overridden from the CLI. No secret
values are read or stored here: AWS credentials are resolved by Boto3's
standard credential provider chain at call time.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from common.errors import ConfigError

ENGINE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = ENGINE_DIR.parent

SCHEMA_VERSION = "1.0.0"
ENGINE_NAME = "iam-drift-auditor-engine"
ENGINE_VERSION = "1.0.0"

VALID_MODES = ("demo", "live")
VALID_LOG_LEVELS = ("debug", "info", "warning", "error")


@dataclass(frozen=True)
class RiskThresholds:
    """Severity band thresholds. These are configurable policy choices, not an industry standard."""

    critical: int = 90
    high: int = 70
    medium: int = 40

    def validate(self) -> "RiskThresholds":
        if not (1 <= self.medium < self.high < self.critical <= 100):
            raise ConfigError(
                "Risk thresholds must satisfy 1 <= medium < high < critical <= 100.",
                {"critical": self.critical, "high": self.high, "medium": self.medium},
            )
        return self

    def as_dict(self) -> dict:
        return {"critical": self.critical, "high": self.high, "medium": self.medium}


@dataclass(frozen=True)
class Settings:
    mode: str
    data_dir: Path
    snapshots_dir: Path
    reports_dir: Path
    schemas_dir: Path
    scripts_dir: Path
    aws_profile: str | None
    aws_region: str
    aws_max_attempts: int
    log_level: str
    thresholds: RiskThresholds = field(default_factory=RiskThresholds)

    def safe_dict(self) -> dict:
        """Settings that are safe to print. Contains no credentials."""
        return {
            "mode": self.mode,
            "data_dir": str(self.data_dir),
            "snapshots_dir": str(self.snapshots_dir),
            "reports_dir": str(self.reports_dir),
            "aws_profile": self.aws_profile,
            "aws_region": self.aws_region,
            "aws_max_attempts": self.aws_max_attempts,
            "log_level": self.log_level,
            "thresholds": self.thresholds.as_dict(),
        }


def _env_int(name: str, default: int, env: dict) -> int:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"Environment variable {name} must be an integer.", {"value": raw}) from exc


def _resolve_dir(raw: str) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute():
        # Relative paths are resolved against the project root so the engine
        # behaves the same whether it is started from engine/ or the backend.
        path = (PROJECT_ROOT / path).resolve()
    return path


def load_settings(overrides: dict | None = None, env: dict | None = None) -> Settings:
    """Build Settings from environment variables plus optional CLI overrides."""
    env = dict(os.environ if env is None else env)
    overrides = {k: v for k, v in (overrides or {}).items() if v is not None}

    mode = str(overrides.get("mode", env.get("APP_MODE", "demo"))).strip().lower()
    if mode not in VALID_MODES:
        raise ConfigError(f"APP_MODE must be one of {', '.join(VALID_MODES)}.", {"value": mode})

    data_dir = _resolve_dir(str(overrides.get("data_dir", env.get("DATA_DIR", "data"))))

    log_level = str(env.get("LOG_LEVEL", "info")).strip().lower()
    if log_level not in VALID_LOG_LEVELS:
        log_level = "info"

    profile = overrides.get("aws_profile", env.get("AWS_PROFILE"))
    profile = profile.strip() if isinstance(profile, str) and profile.strip() else None

    region = str(overrides.get("aws_region", env.get("AWS_REGION") or "us-east-1")).strip()

    max_attempts = _env_int("AWS_MAX_ATTEMPTS", 5, env)
    if not 1 <= max_attempts <= 20:
        raise ConfigError("AWS_MAX_ATTEMPTS must be between 1 and 20.", {"value": max_attempts})

    thresholds = RiskThresholds(
        critical=_env_int("RISK_THRESHOLD_CRITICAL", 90, env),
        high=_env_int("RISK_THRESHOLD_HIGH", 70, env),
        medium=_env_int("RISK_THRESHOLD_MEDIUM", 40, env),
    ).validate()

    return Settings(
        mode=mode,
        data_dir=data_dir,
        snapshots_dir=data_dir / "snapshots",
        reports_dir=data_dir / "reports",
        schemas_dir=PROJECT_ROOT / "shared" / "schemas",
        scripts_dir=PROJECT_ROOT / "scripts",
        aws_profile=profile,
        aws_region=region,
        aws_max_attempts=max_attempts,
        log_level=log_level,
        thresholds=thresholds,
    )


def configure_logging(level: str = "info") -> None:
    """Send logs to stderr so stdout stays reserved for machine-readable JSON."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # Botocore debug logs can include request details; keep them quiet.
    logging.getLogger("botocore").setLevel(logging.WARNING)
    logging.getLogger("boto3").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
