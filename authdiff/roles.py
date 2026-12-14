"""Loads config/authdiff.yaml and turns endpoints into concrete requests."""
import itertools
import logging
from pathlib import Path

import yaml
from pydantic import BaseModel, model_validator

from authdiff.models import Endpoint, PolicyRule, RequestPlan, RoleConfig

logger = logging.getLogger(__name__)


class SeedValue(BaseModel):
    """One real object ID and the role that owns it."""
    value: int | str
    owner: str | None = None


class AuthDiffConfig(BaseModel):
    """Everything the YAML file contains, validated."""
    target_url: str
    roles: list[RoleConfig]
    policy: list[PolicyRule] = []
    seed_ids: dict[str, list[SeedValue]] = {}

    @model_validator(mode="after")
    def check_role_names_exist(self):
        # A typo like owner: "user_c" would silently disable BOLA checks
        # for that object, so we fail at load time with a clear message.
        known = {role.name for role in self.roles}
        for rule in self.policy:
            unknown = set(rule.allowed_roles) - known
            if unknown:
                raise ValueError(f"Policy refers to unknown roles: {sorted(unknown)}")
        for param_name, seeds in self.seed_ids.items():
            for seed in seeds:
                if seed.owner is not None and seed.owner not in known:
                    raise ValueError(
                        f"Seed {param_name}={seed.value} has unknown owner '{seed.owner}'"
                    )
        return self


def load_config(path: str) -> AuthDiffConfig:
    text = Path(path).read_text(encoding="utf-8")
    # safe_load, never yaml.load: plain yaml.load can construct arbitrary
    # Python objects from a crafted file, i.e. run attacker code. A
    # security tool must not have that hole itself.
    raw = yaml.safe_load(text)
    return AuthDiffConfig.model_validate(raw)


def build_request_plans(
    endpoints: list[Endpoint], config: AuthDiffConfig
) -> list[RequestPlan]:
    """Fill {path_params} with seed IDs to make requests we can send."""
    plans: list[RequestPlan] = []

    for endpoint in endpoints:
        # No parameters (e.g. /health): one plan, nothing to fill in.
        if not endpoint.path_params:
            plans.append(RequestPlan(endpoint=endpoint, resolved_path=endpoint.path))
            continue

        # We can only build a request if every parameter has seed IDs.
        # Skip loudly rather than send a request with a literal "{id}".
        missing = [p for p in endpoint.path_params if p not in config.seed_ids]
        if missing:
            logger.warning("Skipping %s %s: no seed IDs for %s",
                           endpoint.method, endpoint.path, missing)
            continue

        # One list of candidate seeds per parameter. product() gives every
        # combination (1 param with 2 seeds -> 2 plans). With 2+ params
        # it would pair seeds that may belong to different owners; proper
        # parent->child chaining is v0.2 work.
        seed_lists = [config.seed_ids[p] for p in endpoint.path_params]
        for combo in itertools.product(*seed_lists):
            resolved_path = endpoint.path
            for param_name, seed in zip(endpoint.path_params, combo):
                resolved_path = resolved_path.replace(
                    "{" + param_name + "}", str(seed.value)
                )
            # The object's owner decides who counts as the "victim".
            owner = combo[0].owner
            plans.append(
                RequestPlan(endpoint=endpoint, resolved_path=resolved_path, owner_role=owner)
            )
    return plans
