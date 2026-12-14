"""Replays every request plan as every role, concurrently."""
import asyncio
import time
from contextlib import AsyncExitStack

import httpx
from pydantic import BaseModel

from authdiff.models import ReplayResult, RequestPlan, RoleConfig

# ReplayResult.status_code must be an int, so a request that never got a
# response (server down, timeout) is recorded as 0. 0 is never 2xx, so it
# can't cause a false finding. The CLI warns when it sees any 0, because
# an unreachable server must not look like "no vulnerabilities found".
NETWORK_ERROR_STATUS = 0


class PlanResults(BaseModel):
    """One request plan plus what every role got back for it."""
    plan: RequestPlan
    results: list[ReplayResult]


async def _send_one(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    plan: RequestPlan,
    role: RoleConfig,
) -> ReplayResult:
    headers: dict[str, str] = {}
    if role.token is not None:
        headers["Authorization"] = f"Bearer {role.token}"
    # Guest has token=None, so it sends NO Authorization header at all.

    # The semaphore caps how many requests are in flight at once, so we
    # don't flood the target. We start the timer INSIDE it so the latency
    # measures the request, not the time spent waiting for a free slot.
    async with semaphore:
        started = time.perf_counter()
        try:
            response = await client.request(
                plan.endpoint.method, plan.resolved_path, headers=headers
            )
        except httpx.HTTPError:
            elapsed_ms = (time.perf_counter() - started) * 1000
            return ReplayResult(
                role=role.name,
                status_code=NETWORK_ERROR_STATUS,
                body=None,
                elapsed_ms=elapsed_ms,
            )
        elapsed_ms = (time.perf_counter() - started) * 1000

    # Bodies may be empty or not JSON (e.g. HTML error pages). That's
    # fine: we only keep JSON objects/arrays, anything else becomes None.
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, (dict, list)):
        body = None

    return ReplayResult(
        role=role.name,
        status_code=response.status_code,
        body=body,
        elapsed_ms=elapsed_ms,
    )


async def replay_all(
    plans: list[RequestPlan],
    roles: list[RoleConfig],
    base_url: str,
    max_concurrency: int = 10,
) -> list[PlanResults]:
    semaphore = asyncio.Semaphore(max_concurrency)

    async with AsyncExitStack() as stack:
        # One HTTP client PER ROLE, not one shared client. A client keeps a
        # cookie jar, so with a shared client a Set-Cookie sent to Admin
        # would be attached to later requests made as User B, silently
        # giving B admin access and producing false findings.
        clients: dict[str, httpx.AsyncClient] = {}
        for role in roles:
            client = httpx.AsyncClient(base_url=base_url, timeout=10.0)
            clients[role.name] = await stack.enter_async_context(client)

        # Build every (plan, role) request, then run them all at once.
        # All tasks exist immediately, but the semaphore lets only
        # `max_concurrency` of them actually send at a time.
        tasks = []
        for plan in plans:
            for role in roles:
                tasks.append(_send_one(clients[role.name], semaphore, plan, role))

        # gather() returns results in the SAME order as the tasks list,
        # even though they finish in random order. We rely on that below.
        flat_results = await asyncio.gather(*tasks)

    # Regroup the flat list: each plan owns the next len(roles) results.
    grouped: list[PlanResults] = []
    position = 0
    for plan in plans:
        chunk = flat_results[position : position + len(roles)]
        position += len(roles)
        grouped.append(PlanResults(plan=plan, results=list(chunk)))
    return grouped
