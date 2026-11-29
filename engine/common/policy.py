"""IAM policy document parsing, normalization and stable serialization.

Normalization makes two documents that AWS would treat identically compare
equal, so that drift detection reports real changes rather than formatting
noise:

* The document may arrive as a dict, a JSON string, or a URL-encoded JSON
  string (the raw IAM API encoding).
* A single statement object becomes a one-item list.
* Action / NotAction / Resource / NotResource become de-duplicated, sorted lists.
  Action service prefixes are lower-cased (IAM action names are
  case-insensitive); de-duplication of actions is case-insensitive.
* Principal values become sorted lists per principal type, except the bare
  string "*".
* Condition values become sorted lists of strings; booleans become
  "true"/"false" as IAM evaluates them.
* Statements are sorted by their canonical JSON and exact duplicates removed.

Normalization does not evaluate the policy. It never claims two documents are
semantically equivalent beyond these syntactic rules.
"""

from __future__ import annotations

import hashlib
import json
from urllib.parse import unquote

from common.errors import PolicyParseError

LIST_KEYS = ("Action", "NotAction", "Resource", "NotResource")
PRINCIPAL_KEYS = ("Principal", "NotPrincipal")
PRINCIPAL_TYPES = ("AWS", "Service", "Federated", "CanonicalUser")
ALLOWED_STATEMENT_KEYS = {"Sid", "Effect", "Condition", *LIST_KEYS, *PRINCIPAL_KEYS}
ALLOWED_DOCUMENT_KEYS = {"Version", "Id", "Statement"}


def canonical_json(value: object) -> str:
    """Stable serialization: sorted keys, no insignificant whitespace."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def stable_hash(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def parse_policy_document(raw: object) -> dict:
    """Turn a raw policy document (dict, JSON string, URL-encoded JSON) into a dict."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    if not isinstance(raw, str):
        raise PolicyParseError("Policy document must be an object or a JSON string.", {"type": type(raw).__name__})
    text = raw.strip()
    if not text:
        raise PolicyParseError("Policy document is empty.")
    if not text.startswith("{"):
        text = unquote(text).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyParseError("Policy document is not valid JSON.", {"error": exc.msg}) from exc
    if not isinstance(parsed, dict):
        raise PolicyParseError("Policy document must be a JSON object.")
    return parsed


def _string_list(value: object, field: str) -> list[str]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list):
        items = value
    else:
        raise PolicyParseError(f"'{field}' must be a string or a list of strings.", {"field": field})
    result = []
    for item in items:
        if not isinstance(item, str):
            raise PolicyParseError(f"'{field}' contains a non-string value.", {"field": field})
        stripped = item.strip()
        if not stripped:
            raise PolicyParseError(f"'{field}' contains an empty value.", {"field": field})
        result.append(stripped)
    return result


def normalize_action(action: str) -> str:
    """Lower-case the service prefix; keep the action name's case for readability."""
    if action == "*":
        return "*"
    if ":" in action:
        service, name = action.split(":", 1)
        return f"{service.lower()}:{name}"
    return action


def _normalize_actions(value: object, field: str) -> list[str]:
    seen: dict[str, str] = {}
    for action in _string_list(value, field):
        normalized = normalize_action(action)
        seen.setdefault(normalized.lower(), normalized)
    return [seen[key] for key in sorted(seen)]


def _normalize_resources(value: object, field: str) -> list[str]:
    return sorted(set(_string_list(value, field)))


def _normalize_principal(value: object, field: str) -> object:
    if isinstance(value, str):
        if value.strip() == "*":
            return "*"
        raise PolicyParseError(f"'{field}' string value must be '*'.", {"field": field})
    if not isinstance(value, dict):
        raise PolicyParseError(f"'{field}' must be '*' or an object.", {"field": field})
    result = {}
    for key in sorted(value):
        if key not in PRINCIPAL_TYPES:
            raise PolicyParseError(f"Unsupported principal type '{key}'.", {"field": field})
        result[key] = sorted(set(_string_list(value[key], f"{field}.{key}")))
    return result


def _condition_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    raise PolicyParseError("Condition values must be strings, numbers or booleans.")


def _normalize_condition(value: object) -> dict:
    if not isinstance(value, dict):
        raise PolicyParseError("'Condition' must be an object.")
    result = {}
    for operator in sorted(value):
        block = value[operator]
        if not isinstance(block, dict):
            raise PolicyParseError(f"Condition operator '{operator}' must map to an object.")
        keys = {}
        for key in sorted(block):
            raw = block[key]
            values = raw if isinstance(raw, list) else [raw]
            keys[key] = sorted({_condition_value(v) for v in values})
        result[operator] = keys
    return result


def normalize_statement(statement: object, index: int = 0) -> dict:
    if not isinstance(statement, dict):
        raise PolicyParseError(f"Statement {index} must be an object.", {"statement_index": index})
    unknown = set(statement) - ALLOWED_STATEMENT_KEYS
    if unknown:
        raise PolicyParseError(
            f"Statement {index} contains unsupported keys.",
            {"statement_index": index, "keys": sorted(unknown)},
        )
    effect = statement.get("Effect")
    if not isinstance(effect, str) or effect.strip().lower() not in ("allow", "deny"):
        raise PolicyParseError(f"Statement {index} has an invalid Effect.", {"statement_index": index})
    if "Action" in statement and "NotAction" in statement:
        raise PolicyParseError(f"Statement {index} has both Action and NotAction.", {"statement_index": index})
    if "Action" not in statement and "NotAction" not in statement:
        raise PolicyParseError(f"Statement {index} has neither Action nor NotAction.", {"statement_index": index})
    if "Resource" in statement and "NotResource" in statement:
        raise PolicyParseError(f"Statement {index} has both Resource and NotResource.", {"statement_index": index})

    normalized: dict = {"Effect": effect.strip().capitalize()}
    if "Sid" in statement:
        if not isinstance(statement["Sid"], str):
            raise PolicyParseError(f"Statement {index} Sid must be a string.", {"statement_index": index})
        normalized["Sid"] = statement["Sid"]
    for key in ("Action", "NotAction"):
        if key in statement:
            normalized[key] = _normalize_actions(statement[key], key)
    for key in ("Resource", "NotResource"):
        if key in statement:
            normalized[key] = _normalize_resources(statement[key], key)
    for key in PRINCIPAL_KEYS:
        if key in statement:
            normalized[key] = _normalize_principal(statement[key], key)
    if "Condition" in statement:
        condition = _normalize_condition(statement["Condition"])
        if condition:
            normalized["Condition"] = condition
    return normalized


def normalize_policy_document(raw: object) -> dict:
    """Parse and normalize a policy document. Raises PolicyParseError if malformed."""
    document = parse_policy_document(raw)
    unknown = set(document) - ALLOWED_DOCUMENT_KEYS
    if unknown:
        raise PolicyParseError("Policy document contains unsupported top-level keys.", {"keys": sorted(unknown)})
    if "Statement" not in document:
        raise PolicyParseError("Policy document has no Statement.")
    statements = document["Statement"]
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        raise PolicyParseError("'Statement' must be an object or a list.")

    normalized_statements = [normalize_statement(s, i) for i, s in enumerate(statements)]
    unique = {canonical_json(s): s for s in normalized_statements}
    result: dict = {}
    if "Version" in document:
        result["Version"] = str(document["Version"])
    if "Id" in document and isinstance(document["Id"], str):
        result["Id"] = document["Id"]
    result["Statement"] = [unique[key] for key in sorted(unique)]
    return result


def iter_statements(document: dict | None, effect: str | None = None):
    """Yield normalized statements, optionally filtered by effect."""
    if not document:
        return
    for statement in document.get("Statement", []):
        if effect is None or statement.get("Effect") == effect:
            yield statement
