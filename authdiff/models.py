"""Core data models shared by every AuthDiff module."""
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

# Literal restricts method to these exact strings, so a typo like "GTE"
# fails at parse time instead of silently producing a broken request.
HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]


class FindingType(str, Enum):
    BOLA = "BOLA"  # OWASP API1: wrong user reached someone's object
    BFLA = "BFLA"  # OWASP API5: wrong role reached a privileged function


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        # Enums have no natural order, so we define one explicitly.
        # Used by `--fail-on`.
        order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        return order.index(self)


class BodyField(BaseModel):
    """One top-level JSON field an endpoint expects in its request body."""
    name: str
    type: str  # JSON-schema type: "string", "integer", "number", "boolean", ...
    required: bool = False


class Endpoint(BaseModel):
    """One operation from the OpenAPI spec, e.g. GET /accounts/{account_id}."""
    method: HttpMethod
    path: str
    operation_id: str | None = None
    path_params: list[str] = Field(default_factory=list)
    requires_auth: bool = True
    tag: str | None = None
    # Fields to send as JSON on POST/PUT/PATCH. Empty for GET/DELETE.
    body_fields: list[BodyField] = Field(default_factory=list)


class RoleConfig(BaseModel):
    """A test identity the scanner replays requests as."""
    name: str  # "admin", "user_a", "user_b", "guest"
    token: str | None = None  # None means send no Authorization header
    user_id: int | None = None


class PolicyRule(BaseModel):
    """Declares who SHOULD be allowed to call an endpoint (drives BFLA)."""
    method: HttpMethod
    path_pattern: str
    allowed_roles: list[str]


class RequestPlan(BaseModel):
    """A concrete request ready to send, with path params filled in."""
    endpoint: Endpoint
    resolved_path: str  # e.g. "/accounts/1"
    owner_role: str | None = None  # who owns this object (drives BOLA)
    # JSON body to send for POST/PUT/PATCH; None for GET/DELETE.
    body: dict[str, Any] | None = None
    # If set, ONLY this role replays the plan. Used for requests that change
    # state: each gets its own freshly created object, so roles never race
    # to modify (or delete) the same object.
    acting_role: str | None = None


class ReplayResult(BaseModel):
    """What came back when one role sent one request."""
    role: str
    status_code: int
    body: dict[str, Any] | list[Any] | None = None
    elapsed_ms: float


class DependencyEdge(BaseModel):
    """v0.2: 'producer's response field feeds consumer's path/body param'."""
    producer: Endpoint
    consumer: Endpoint
    json_path: str  # where in producer's response, e.g. "$.id"
    param_name: str  # which consumer parameter it fills, e.g. "account_id"


class Finding(BaseModel):
    """One detected authorization flaw."""
    type: FindingType
    severity: Severity
    endpoint: Endpoint
    attacker_role: str
    victim_role: str | None = None  # BFLA has no victim object
    evidence: str  # human-readable explanation of why this is a finding
    repro_curl: str  # command that reproduces it
    # Prerequisite requests (e.g. the victim's POST), run before repro_curl.
    setup_curls: list[str] = Field(default_factory=list)
