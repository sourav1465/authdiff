"""Resource dependency graph + runtime object creation.

Idea: some endpoints PRODUCE an ID that other endpoints CONSUME. In VulnBank:

    POST /accounts  --(response field $.id)-->  GET/PUT/DELETE /accounts/{account_id}

Instead of hard-coded seed IDs, we create real objects at scan time, as
known owners, so we always know who owns what (the BOLA oracle).
"""
import logging
import re
from contextlib import AsyncExitStack
from typing import Any

import httpx

from authdiff.models import BodyField, DependencyEdge, Endpoint, RequestPlan, RoleConfig

logger = logging.getLogger(__name__)

CONSUMER_METHODS = {"GET", "PUT", "PATCH", "DELETE"}

# Where a created object's ID lives in the POST response. FastAPI specs
# usually don't describe responses, so we use the REST convention "id" and
# fall back to "<param_name>" (e.g. "account_id") when it is missing.
DEFAULT_ID_JSON_PATH = "$.id"


# ---------------------------------------------------------------- the graph

def find_edges(endpoints: list[Endpoint]) -> list[DependencyEdge]:
    """Link every POST collection endpoint to the endpoints below it.

    A producer is a POST with no path params, such as POST /accounts.
    A consumer lives under it with exactly one ID, such as
    /accounts/{account_id} or /accounts/{account_id}/statements.
    Nested IDs (/accounts/{a}/transactions/{t}) are not supported yet.
    """
    producers = [e for e in endpoints if e.method == "POST" and not e.path_params]

    edges: list[DependencyEdge] = []
    for producer in producers:
        collection = producer.path.rstrip("/")
        pattern = re.compile(re.escape(collection) + r"/\{(\w+)\}")

        for consumer in endpoints:
            if consumer.method not in CONSUMER_METHODS:
                continue
            match = pattern.match(consumer.path)
            if match is None:
                continue
            param_name = match.group(1)
            if consumer.path_params != [param_name]:
                continue  # needs more than one ID: unsupported for now
            edges.append(
                DependencyEdge(
                    producer=producer,
                    consumer=consumer,
                    json_path=DEFAULT_ID_JSON_PATH,
                    param_name=param_name,
                )
            )
    return edges


# ------------------------------------------------------------ small helpers

def _sample_value(field_type: str, label: str) -> Any:
    # Simple type-based values. Constraints such as min length, enum or
    # format are not read from the spec yet, so strict APIs may reject these.
    if field_type == "integer":
        return 1
    if field_type == "number":
        return 1.5
    if field_type == "boolean":
        return True
    if field_type == "array":
        return []
    if field_type == "object":
        return {}
    return f"authdiff-{label}"  # strings, and any type we don't recognise


def generate_payload(fields: list[BodyField], label: str) -> dict[str, Any]:
    """Build a JSON body from the spec's fields.

    We include optional fields too, so PUT/PATCH actually change something
    (an update that changes nothing proves nothing). `label` goes into
    strings so a created object is recognisable on the target afterwards.
    """
    return {field.name: _sample_value(field.type, label) for field in fields}


def extract_json_path(body: Any, json_path: str) -> Any:
    """Read a value with a dotted path like "$.id" or "$.data.id"."""
    if not json_path.startswith("$."):
        raise ValueError(f"Unsupported json_path: {json_path}")
    node = body
    for key in json_path[2:].split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


async def _create_object(
    client: httpx.AsyncClient, owner: RoleConfig, edge: DependencyEdge
) -> int | str | None:
    """Call the producer POST as `owner` and return the new object's ID."""
    producer = edge.producer
    payload = generate_payload(producer.body_fields, label=owner.name)
    headers = {"Authorization": f"Bearer {owner.token}"}

    try:
        response = await client.request(
            producer.method, producer.path, json=payload, headers=headers
        )
    except httpx.HTTPError as error:
        logger.warning("Could not create %s as %s: %s", producer.path, owner.name, error)
        return None

    if not 200 <= response.status_code < 300:
        logger.warning(
            "Creating %s as %s failed with HTTP %s",
            producer.path, owner.name, response.status_code,
        )
        return None

    try:
        body = response.json()
    except ValueError:
        logger.warning("Create response of %s was not JSON", producer.path)
        return None

    # Try "$.id" first, then "$.<param_name>".
    for path in (edge.json_path, f"$.{edge.param_name}"):
        value = extract_json_path(body, path)
        # bool is a subclass of int in Python, so exclude it explicitly.
        if isinstance(value, (int, str)) and not isinstance(value, bool):
            return value

    logger.warning("No ID found in the create response of %s", producer.path)
    return None


# -------------------------------------------------------------- plan building

async def build_plans(
    endpoints: list[Endpoint],
    roles: list[RoleConfig],
    base_url: str,
    privileged_roles: frozenset[str] = frozenset({"admin"}),
    created: list[tuple[str, str]] | None = None,
) -> list[RequestPlan]:
    """Create real objects as each owner, and return plans that use them."""
    edges = find_edges(endpoints)

    # Owners = ordinary logged-in users (admin is privileged, guest has no token).
    owners = [r for r in roles if r.token is not None and r.name not in privileged_roles]
    # Roles that attempt state-changing requests. Admin is skipped: it is
    # allowed everywhere, so its results would never be a finding.
    acting_roles = [r for r in roles if r.name not in privileged_roles]

    plans: list[RequestPlan] = []

    # Endpoints without an ID in the path: nothing to create, but only
    # GET is replayed. A POST here is a producer (used below), and
    # other writes without an object (e.g. PUT /settings) would change
    # shared state we can't restore.
    for endpoint in endpoints:
        if not endpoint.path_params and endpoint.method == "GET":
            plans.append(RequestPlan(endpoint=endpoint, resolved_path=endpoint.path))

    # Be loud about endpoints we cannot build requests for.
    covered = {(e.consumer.method, e.consumer.path) for e in edges}
    for endpoint in endpoints:
        if endpoint.path_params and (endpoint.method, endpoint.path) not in covered:
            logger.warning(
                "Skipping %s %s: no POST endpoint creates its ID (or it needs several IDs)",
                endpoint.method, endpoint.path,
            )

    async with AsyncExitStack() as stack:
        # One client per owner so cookies can't leak between identities.
        clients: dict[str, httpx.AsyncClient] = {}
        for owner in owners:
            client = httpx.AsyncClient(base_url=base_url, timeout=10.0)
            clients[owner.name] = await stack.enter_async_context(client)

        for edge in edges:
            consumer = edge.consumer
            is_read_only = consumer.method == "GET"
            body = (
                generate_payload(consumer.body_fields, label="replay")
                if consumer.body_fields else None
            )

            for owner in owners:
                # Read-only: ONE object per owner, and every role reads that
                # same object. Mutating: one NEW object for each acting role,
                # because if the attacker's DELETE succeeds, the owner's own
                # DELETE would then fail with 404 and we'd misjudge both.
                if is_read_only:
                    acting_for_this_owner: list[RoleConfig | None] = [None]
                else:
                    acting_for_this_owner = list(acting_roles)

                for acting in acting_for_this_owner:
                    object_id = await _create_object(clients[owner.name], owner, edge)
                    if object_id is None:
                        continue  # already logged; skip this plan
                    # Record it NOW, so it can be cleaned up even if a later
                    # step crashes or the user presses Ctrl+C.
                    if created is not None:
                        item_path = f"{edge.producer.path.rstrip('/')}/{object_id}"
                        created.append((item_path, owner.name))
                    plans.append(
                        RequestPlan(
                            endpoint=consumer,
                            resolved_path=consumer.path.replace(
                                "{" + edge.param_name + "}", str(object_id)
                            ),
                            owner_role=owner.name,
                            body=body,
                            acting_role=acting.name if acting else None,
                        )
                    )
    return plans
