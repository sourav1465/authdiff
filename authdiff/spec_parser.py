"""Turns an OpenAPI spec (openapi.json) into a list of Endpoint objects."""
import json
from pathlib import Path
from typing import Any

import httpx

from authdiff.models import BodyField, Endpoint

# A "path item" (paths["/accounts/{id}"]) holds operations keyed by
# lowercase HTTP method ("get", "post", ...), but ALSO non-method keys
# like "parameters" and "summary". So we ask for the methods we want
# by name instead of looping over every key.
ALL_METHODS = ["get", "post", "put", "patch", "delete"]

# Default stays GET-only on purpose. POST/PUT/PATCH/DELETE CHANGE data:
# replaying DELETE /accounts/1 as every role would really delete
# account 1. Mutating methods must be an explicit opt-in by the caller
# (and in Batch 2 the scanner will only mutate objects it created itself).
DEFAULT_METHODS = ["get"]


def load_spec(source: str) -> dict[str, Any]:
    """Load the spec from a URL or a local file path."""
    if source.startswith(("http://", "https://")):
        response = httpx.get(source, timeout=10.0)
        response.raise_for_status()  # fail loudly on 404/500, not later
        return response.json()
    return json.loads(Path(source).read_text(encoding="utf-8"))


def _resolve_ref(spec: dict[str, Any], ref: str) -> dict[str, Any]:
    """Follow a local reference like '#/components/parameters/AccountId'.

    Big specs avoid repetition by defining a parameter, schema or body
    once under `components` and pointing to it with $ref. We only support
    local refs (starting with '#/'), because following refs to other files
    or URLs would mean fetching arbitrary remote content.
    """
    if not ref.startswith("#/"):
        raise ValueError(f"Only local $ref is supported, got: {ref}")
    node: Any = spec
    for part in ref[2:].split("/"):
        # '~1' and '~0' are JSON-Pointer escapes for '/' and '~'
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node


def _resolve_schema(
    spec: dict[str, Any], schema: dict[str, Any], _seen: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """Return a schema with $ref (and allOf) flattened into one dict.

    FastAPI's body schema usually looks like
        {"$ref": "#/components/schemas/AccountCreate"}
    which is only a pointer; the real "properties" live at the target.
    A schema can also point to another $ref, or combine pieces with
    `allOf`, so we keep following until we reach a concrete schema.
    """
    if "$ref" in schema:
        ref = schema["$ref"]
        # A schema that (indirectly) points back at itself would make us
        # loop forever, so remember which refs we are already inside.
        if ref in _seen:
            raise ValueError(f"Circular $ref: {ref}")
        return _resolve_schema(spec, _resolve_ref(spec, ref), _seen | {ref})

    if "allOf" in schema:
        # allOf = "must satisfy all of these", i.e. merge their fields.
        merged: dict[str, Any] = {"properties": {}, "required": []}
        for part in schema["allOf"]:
            resolved = _resolve_schema(spec, part, _seen)
            merged["properties"].update(resolved.get("properties", {}))
            merged["required"].extend(resolved.get("required", []))
        return merged

    return schema


def _json_type(spec: dict[str, Any], prop: dict[str, Any]) -> str:
    """Work out the JSON type of one property, e.g. 'string' or 'number'."""
    prop = _resolve_schema(spec, prop)

    # Optional fields from FastAPI/Pydantic v2 look like
    #   {"anyOf": [{"type": "string"}, {"type": "null"}]}
    # i.e. "string OR null". We want the real type, so skip "null".
    for key in ("anyOf", "oneOf"):
        for option in prop.get(key, []):
            option_type = _json_type(spec, option)
            if option_type != "null":
                return option_type

    declared = prop.get("type")
    if isinstance(declared, list):  # OpenAPI 3.1 style: ["string", "null"]
        declared = next((t for t in declared if t != "null"), None)
    return declared or "unknown"


def _get_body_fields(spec: dict[str, Any], operation: dict[str, Any]) -> list[BodyField]:
    """List the top-level JSON fields the operation expects in its body."""
    request_body = operation.get("requestBody")
    if request_body is None:
        return []  # GET and DELETE usually have no body
    if "$ref" in request_body:  # the whole requestBody can be a $ref too
        request_body = _resolve_ref(spec, request_body["$ref"])

    # `content` is keyed by media type. We only generate JSON bodies; form
    # uploads and XML are out of scope for now.
    json_content = request_body.get("content", {}).get("application/json")
    if json_content is None:
        return []

    schema = _resolve_schema(spec, json_content.get("schema", {}))
    required_names = set(schema.get("required", []))

    fields: list[BodyField] = []
    for name, prop in schema.get("properties", {}).items():
        fields.append(
            BodyField(
                name=name,
                type=_json_type(spec, prop),
                required=name in required_names,
            )
        )
    return fields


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
    URL, so those are the ones we keep. (The JSON request BODY is a
    separate thing, not a parameter; see _get_body_fields.)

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


def parse_endpoints(source: str, methods: list[str] | None = None) -> list[Endpoint]:
    """Main entry point: spec location in, list of Endpoints out.

    `methods` picks which HTTP methods to return (case-insensitive).
    Default is GET only; pass ALL_METHODS to include writes.
    """
    wanted = [m.lower() for m in (methods or DEFAULT_METHODS)]
    spec = load_spec(source)

    # A top-level `security` applies to every operation by default.
    global_security = spec.get("security", [])

    endpoints: list[Endpoint] = []
    for path, path_item in spec.get("paths", {}).items():
        for method in wanted:
            operation = path_item.get(method)
            if operation is None:
                continue  # this path doesn't offer that method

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
                    body_fields=_get_body_fields(spec, operation),
                )
            )
    return endpoints
