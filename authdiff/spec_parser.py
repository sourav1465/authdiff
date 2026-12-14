"""Turns an OpenAPI spec (openapi.json) into a list of Endpoint objects."""
import json
from pathlib import Path
from typing import Any

import httpx

from authdiff.models import Endpoint

# A "path item" (paths["/accounts/{id}"]) holds operations keyed by
# lowercase HTTP method ("get", "post", ...), but ALSO non-method keys
# like "parameters" and "summary". So we ask for the methods we want
# by name instead of looping over every key.
# v0.1 scans GET only; v0.2 will add post/put/delete.
SCANNED_METHODS = ["get"]


def load_spec(source: str) -> dict[str, Any]:
    """Load the spec from a URL or a local file path."""
    if source.startswith(("http://", "https://")):
        response = httpx.get(source, timeout=10.0)
        response.raise_for_status()  # fail loudly on 404/500, not later
        return response.json()
    return json.loads(Path(source).read_text(encoding="utf-8"))


def _resolve_ref(spec: dict[str, Any], ref: str) -> dict[str, Any]:
    """Follow a local reference like '#/components/parameters/AccountId'.

    Big specs avoid repetition by defining a parameter once under
    `components` and pointing to it with $ref. We only support local
    refs (starting with '#/'), because following refs to other files or
    URLs would mean fetching arbitrary remote content.
    """
    if not ref.startswith("#/"):
        raise ValueError(f"Only local $ref is supported, got: {ref}")
    node: Any = spec
    for part in ref[2:].split("/"):
        # '~1' and '~0' are JSON-Pointer escapes for '/' and '~'
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node


def _get_path_param_names(
    spec: dict[str, Any], path_item: dict[str, Any], operation: dict[str, Any]
) -> list[str]:
    """Return the names of parameters that live inside the URL path.

    OpenAPI parameters declare WHERE they go with the `in` field:
      - "path"   -> inside the URL:      /accounts/{account_id}
      - "query"  -> after the '?':       /accounts?limit=10
      - "header" -> in an HTTP header:   X-Request-Id: 123
      - "cookie" -> in the Cookie header
    Only "path" parameters are object IDs we must fill in to build a
    URL, so those are the ones we keep. (Query params matter for
    other attacks later, but not for BOLA via path IDs.)

    Parameters can be declared at two levels: on the path item (shared
    by all methods) and on the operation. A parameter with the same
    name+location on the operation OVERRIDES the shared one, so we
    process the shared list first and the operation list second.
    """
    declared = path_item.get("parameters", []) + operation.get("parameters", [])

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for raw_param in declared:
        if "$ref" in raw_param:
            param = _resolve_ref(spec, raw_param["$ref"])
        else:
            param = raw_param
        # Same key written twice -> the later (operation-level) one wins.
        merged[(param["name"], param["in"])] = param

    return [name for (name, location) in merged if location == "path"]


def _auth_required(security: list[dict[str, Any]]) -> bool:
    """Decide from an effective `security` list whether auth is needed.

    `security` is a list of alternatives; satisfying ANY one is enough.
    - missing/empty list      -> no auth required
    - a `{}` entry in the list -> "no auth" is one valid alternative,
      so auth is optional (and therefore not required)
    """
    if not security:
        return False
    if any(len(alternative) == 0 for alternative in security):
        return False
    return True


def parse_endpoints(source: str) -> list[Endpoint]:
    """Main entry point: spec location in, list of Endpoints out."""
    spec = load_spec(source)

    # A top-level `security` applies to every operation by default.
    global_security = spec.get("security", [])

    endpoints: list[Endpoint] = []
    for path, path_item in spec.get("paths", {}).items():
        for method in SCANNED_METHODS:
            operation = path_item.get(method)
            if operation is None:
                continue  # this path has no GET

            # Operation-level `security` REPLACES the global one. We use
            # .get(key, default) so that an explicit `security: []` (meaning
            # "this endpoint is public even though the API default is
            # protected") is respected rather than falling back to global.
            effective_security = operation.get("security", global_security)

            tags = operation.get("tags", [])
            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=path,
                    operation_id=operation.get("operationId"),
                    path_params=_get_path_param_names(spec, path_item, operation),
                    requires_auth=_auth_required(effective_security),
                    tag=tags[0] if tags else None,
                )
            )
    return endpoints
