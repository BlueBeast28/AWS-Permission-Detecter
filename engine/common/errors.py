"""Engine exception hierarchy.

Each error carries a stable machine-readable code and a CLI exit code. The
backend maps these codes to HTTP responses, so keep them in sync with
backend/services/pythonEngine.service.js.
"""

from __future__ import annotations


class AuditorError(Exception):
    code = "ENGINE_ERROR"
    exit_code = 1

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "details": self.details}


class ConfigError(AuditorError):
    code = "CONFIG_ERROR"
    exit_code = 2


class NotFoundError(AuditorError):
    code = "NOT_FOUND"
    exit_code = 3


class ValidationError(AuditorError):
    code = "VALIDATION_ERROR"
    exit_code = 4


class PolicyParseError(ValidationError):
    code = "MALFORMED_POLICY"


class SnapshotConflictError(ValidationError):
    code = "SNAPSHOT_CONFLICT"


class AwsCredentialsError(AuditorError):
    code = "AWS_CREDENTIALS_ERROR"
    exit_code = 5


class AwsPermissionError(AuditorError):
    code = "AWS_ACCESS_DENIED"
    exit_code = 5


class AwsApiError(AuditorError):
    code = "AWS_API_ERROR"
    exit_code = 6


class StorageError(AuditorError):
    code = "STORAGE_ERROR"
    exit_code = 7
