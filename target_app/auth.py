"""Authentication for the sandbox app.

Real APIs use JWTs or sessions. We use static bearer tokens so the demo is
fully offline and the scanner can be configured with fixed tokens.
Guest = no Authorization header at all.
"""
from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

# auto_error=False: a missing header gives us None instead of an automatic
# 403, so *we* decide what a guest is allowed to do.
bearer_scheme = HTTPBearer(auto_error=False)


@dataclass
class Principal:
    """Who is making this request, as decided by their token."""
    user_id: int
    username: str
    is_admin: bool


# token -> identity. The scanner's config file must use these same tokens.
TOKENS: dict[str, Principal] = {
    "token-admin": Principal(user_id=1, username="admin", is_admin=True),
    "token-user-a": Principal(user_id=2, username="alice", is_admin=False),
    "token-user-b": Principal(user_id=3, username="bob", is_admin=False),
}


def require_login(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> Principal:
    """Dependency for any endpoint that needs a logged-in user.

    401 = "we don't know who you are" (authentication failure).
    403 = "we know who you are, but you can't do this" (authorization failure).
    Keeping these two straight matters for the scanner's classifier later.
    """
    if credentials is None or credentials.credentials not in TOKENS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return TOKENS[credentials.credentials]
