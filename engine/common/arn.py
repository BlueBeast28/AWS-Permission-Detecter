"""Conservative wildcard and ARN coverage checks.

IAM pattern matching supports '*' (any sequence) and '?' (one character).
The question these helpers answer is: "does pattern BROAD match everything
that pattern NARROW matches?" They return one of three answers:

* "yes"      - provably covered (identical, '*', or a literal matched by a wildcard)
* "no"       - provably not covered
* "unknown"  - both sides contain wildcards or policy variables in a shape this
               tool does not reason about; callers must surface uncertainty.

This is string-pattern reasoning only. It does not evaluate conditions,
service-specific ARN semantics, resource policies, SCPs or session policies,
and it must not be presented as effective-permission evaluation.
"""

from __future__ import annotations

import re
from functools import lru_cache

YES = "yes"
NO = "no"
UNKNOWN = "unknown"


def has_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def has_policy_variable(value: str) -> bool:
    return "${" in value


@lru_cache(maxsize=4096)
def _compile(pattern: str, case_sensitive: bool) -> re.Pattern:
    parts = []
    for char in pattern:
        if char == "*":
            parts.append(".*")
        elif char == "?":
            parts.append(".")
        else:
            parts.append(re.escape(char))
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile("^" + "".join(parts) + "$", flags | re.DOTALL)


def wildcard_match(pattern: str, value: str, case_sensitive: bool = True) -> bool:
    return bool(_compile(pattern, case_sensitive).match(value))


def _literal_prefix(pattern: str) -> str:
    for index, char in enumerate(pattern):
        if char in "*?":
            return pattern[:index]
    return pattern


def pattern_covers(broad: str, narrow: str, case_sensitive: bool = True) -> str:
    """Does BROAD match every string NARROW can match?"""
    if not case_sensitive:
        broad, narrow = broad.lower(), narrow.lower()
    if broad == narrow or broad == "*":
        return YES
    if not has_wildcard(narrow):
        return YES if wildcard_match(broad, narrow, True) else NO
    if not has_wildcard(broad):
        # A literal can only match itself; a wildcard pattern matches more.
        return NO
    # Both contain wildcards. Handle the common "prefix*" shape exactly.
    if broad.endswith("*") and not has_wildcard(broad[:-1]):
        prefix = broad[:-1]
        if _literal_prefix(narrow).startswith(prefix):
            return YES
        # If the fixed parts are incompatible we can still say "no".
        narrow_prefix = _literal_prefix(narrow)
        if not prefix.startswith(narrow_prefix) and not narrow_prefix.startswith(prefix):
            return NO
        # NARROW is "Q*" with Q a strict prefix of BROAD's prefix: NARROW is broader.
        if narrow.endswith("*") and not has_wildcard(narrow[:-1]) and prefix.startswith(narrow[:-1]):
            return NO
        return UNKNOWN
    return UNKNOWN


def action_covers(broad: str, narrow: str) -> str:
    """IAM action names are case-insensitive."""
    return pattern_covers(broad, narrow, case_sensitive=False)


def parse_arn(value: str) -> dict | None:
    parts = value.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return None
    return {
        "partition": parts[1],
        "service": parts[2],
        "region": parts[3],
        "account": parts[4],
        "resource": parts[5],
    }


def resource_covers(broad: str, narrow: str) -> str:
    """Does resource pattern BROAD include everything NARROW includes?"""
    if broad == narrow or broad == "*":
        return YES
    if narrow == "*":
        return NO
    if has_policy_variable(broad) or has_policy_variable(narrow):
        return UNKNOWN
    if not has_wildcard(narrow):
        return YES if wildcard_match(broad, narrow, True) else NO

    parsed_broad = parse_arn(broad)
    parsed_narrow = parse_arn(narrow)
    if parsed_broad is None or parsed_narrow is None:
        return UNKNOWN

    answers = []
    for field in ("partition", "service", "region", "account"):
        answers.append(pattern_covers(parsed_broad[field], parsed_narrow[field], case_sensitive=False))
    answers.append(pattern_covers(parsed_broad["resource"], parsed_narrow["resource"], case_sensitive=True))
    if NO in answers:
        return NO
    if UNKNOWN in answers:
        return UNKNOWN
    return YES


def best_coverage(answers) -> str:
    """Combine coverage answers from several candidate patterns: any yes wins."""
    seen_unknown = False
    for answer in answers:
        if answer == YES:
            return YES
        if answer == UNKNOWN:
            seen_unknown = True
    return UNKNOWN if seen_unknown else NO


def account_from_principal(value: str) -> str | None:
    """Extract the 12-digit account from an AWS principal (ARN or bare account ID)."""
    if re.fullmatch(r"[0-9]{12}", value):
        return value
    parsed = parse_arn(value)
    if parsed and re.fullmatch(r"[0-9]{12}", parsed["account"]):
        return parsed["account"]
    return None


def service_of_action(action: str) -> str:
    if action == "*" or ":" not in action:
        return "*"
    return action.split(":", 1)[0].lower()
