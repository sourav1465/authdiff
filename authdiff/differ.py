"""Structural comparison of the owner's response and an attacker's response.

Why this exists: HTTP 200 alone does not prove a leak. APIs often answer
200 with an empty list, an empty object, or an error envelope such as
{"error": "forbidden"}. Comparing the BODIES tells those harmless cases
apart from a real exposure.
"""
import json
import re
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

VOLATILE_PLACEHOLDER = "<volatile>"
UUID_PLACEHOLDER = "<uuid>"
TIMESTAMP_PLACEHOLDER = "<timestamp>"

# Key names (compared in lowercase, without "_" or "-") whose value changes
# on every request. Keys ending in _at / _time (created_at, expires_at...)
# are handled separately in _is_volatile_key.
VOLATILE_KEY_NAMES = {
    "requestid", "traceid", "correlationid", "spanid",
    "etag", "nonce", "timestamp", "ts", "servertime",
}

UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# A full date AND time. A plain date such as "2026-11-01" is deliberately
# NOT matched: in a bank statement it is real data, not a volatile stamp.
TIMESTAMP_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$"
)

MAX_DIFFERENCES = 50  # enough for a report, avoids huge output


class DiffVerdict(str, Enum):
    LEAK = "leak"              # same data after cleaning: attacker saw the owner's data
    SAME_SHAPE = "same_shape"  # same fields and types, but values differ
    DIFFERENT = "different"    # different fields/types (error envelope, redacted view...)
    EMPTY = "empty"            # owner got data, attacker got an empty body
    BOTH_EMPTY = "both_empty"  # neither body has content: bodies tell us nothing


class DiffResult(BaseModel):
    verdict: DiffVerdict
    # Human-readable path-level differences, e.g. "$.balance: owner=1.5 attacker=2.0".
    # The v0.3 dashboard will show these in its side-by-side diff viewer.
    differences: list[str] = Field(default_factory=list)

    def confirms_exposure(self, method: str) -> bool:
        """Does the body evidence support reporting a finding?

        This only judges the BODIES; the caller must already have seen a
        2xx status for the attacker. `method` matters because of how
        graph.py builds requests: GET plans let every role read the SAME
        object, but state-changing plans give each role its OWN fresh object.
        """
        if self.verdict == DiffVerdict.LEAK:
            return True
        if self.verdict == DiffVerdict.SAME_SHAPE:
            # GET, same object, yet different values: the server may have
            # returned the attacker's OWN data, so this needs human review.
            # For writes the objects differ (ids, ibans...), so differing
            # values are expected and the matching shape is the evidence.
            return method.upper() != "GET"
        if self.verdict == DiffVerdict.BOTH_EMPTY:
            # A successful DELETE (204) or PUT legitimately has no body, so
            # the status code has to speak for itself. An empty GET proves
            # nothing was exposed.
            return method.upper() != "GET"
        return False  # EMPTY, DIFFERENT


def _is_volatile_key(key: str, extra_ignored: frozenset[str]) -> bool:
    if key in extra_ignored:
        return True
    lowered = key.lower()
    if lowered.endswith(("_at", "_time", "_timestamp")):  # created_at
        return True
    if re.search(r"[a-z0-9](At|Time|Timestamp)$", key):  # createdAt
        return True
    return lowered.replace("_", "").replace("-", "") in VOLATILE_KEY_NAMES


def normalize(value: Any, extra_ignored: frozenset[str] = frozenset()) -> Any:
    """Replace volatile values with placeholders so they cannot cause a diff.

    We REPLACE instead of deleting: the key still exists, so the response
    shape is preserved and only the changing value is ignored.
    Trade-off: because UUID values are ignored, two objects that differ
    ONLY by their UUID look identical. Other fields (names, balances,
    numeric ids) normally tell objects apart.
    """
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if _is_volatile_key(key, extra_ignored):
                cleaned[key] = VOLATILE_PLACEHOLDER
            else:
                cleaned[key] = normalize(item, extra_ignored)
        return cleaned

    if isinstance(value, list):
        items = [normalize(item, extra_ignored) for item in value]
        # APIs often return lists in no guaranteed order, so we sort to
        # make [a, b] and [b, a] compare equal.
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True))

    if isinstance(value, str):
        if UUID_PATTERN.match(value):
            return UUID_PLACEHOLDER
        if TIMESTAMP_PATTERN.match(value):
            return TIMESTAMP_PLACEHOLDER
    return value


def is_empty(value: Any) -> bool:
    """True for None, "", [], {} and containers holding only such things."""
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip() == ""
    if isinstance(value, dict):
        return all(is_empty(item) for item in value.values())
    if isinstance(value, list):
        return all(is_empty(item) for item in value)
    # 0 and False are REAL values: an account balance of 0 is data.
    return False


def _type_name(value: Any) -> str:
    # bool must be checked before int, because in Python True is an int.
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def same_shape(a: Any, b: Any) -> bool:
    """Same field names and same JSON types, ignoring the actual values."""
    # null is a wildcard: an optional field can be null in one response and
    # filled in the other without the records being different kinds.
    if a is None or b is None:
        return True
    type_a, type_b = _type_name(a), _type_name(b)
    if type_a != type_b:
        return False
    if type_a == "object":
        if a.keys() != b.keys():
            return False
        return all(same_shape(a[key], b[key]) for key in a)
    if type_a == "array":
        # An empty list says nothing about its items' shape. Otherwise we
        # assume the items are alike and compare the first of each.
        if not a or not b:
            return True
        return same_shape(a[0], b[0])
    return True


def _scalars_equal(a: Any, b: Any) -> bool:
    # In Python True == 1, but in JSON they are different things.
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    return a == b


def _collect_differences(owner: Any, attacker: Any, path: str, out: list[str]) -> None:
    if len(out) >= MAX_DIFFERENCES:
        return
    if isinstance(owner, dict) and isinstance(attacker, dict):
        for key in sorted(set(owner) | set(attacker)):
            child = f"{path}.{key}"
            if key not in attacker:
                out.append(f"{child}: present for owner, missing for attacker")
            elif key not in owner:
                out.append(f"{child}: missing for owner, present for attacker")
            else:
                _collect_differences(owner[key], attacker[key], child, out)
    elif isinstance(owner, list) and isinstance(attacker, list):
        if len(owner) != len(attacker):
            out.append(f"{path}: owner has {len(owner)} item(s), attacker has {len(attacker)}")
        else:
            for index, (o_item, a_item) in enumerate(zip(owner, attacker)):
                _collect_differences(o_item, a_item, f"{path}[{index}]", out)
    elif not _scalars_equal(owner, attacker):
        out.append(f"{path}: owner={owner!r} attacker={attacker!r}")


def compare_responses(
    owner_body: Any,
    attacker_body: Any,
    ignore_keys: set[str] | None = None,
) -> DiffResult:
    """Compare two 2xx response bodies and say what the attacker got."""
    owner_empty = is_empty(owner_body)
    attacker_empty = is_empty(attacker_body)

    if owner_empty and attacker_empty:
        return DiffResult(verdict=DiffVerdict.BOTH_EMPTY)
    if attacker_empty:
        # The owner sees real data, the attacker sees nothing: the server
        # answered 200 but exposed nothing. This is the harmless case.
        return DiffResult(verdict=DiffVerdict.EMPTY)

    extra = frozenset(ignore_keys or ())
    owner_clean = normalize(owner_body, extra)
    attacker_clean = normalize(attacker_body, extra)

    differences: list[str] = []
    _collect_differences(owner_clean, attacker_clean, "$", differences)

    # No differences left after cleaning: the attacker saw the same data.
    if not differences:
        return DiffResult(verdict=DiffVerdict.LEAK)
    if same_shape(owner_clean, attacker_clean):
        return DiffResult(verdict=DiffVerdict.SAME_SHAPE, differences=differences)
    return DiffResult(verdict=DiffVerdict.DIFFERENT, differences=differences)
