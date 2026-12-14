"""VulnBank: an INTENTIONALLY vulnerable API. Never deploy this publicly.

Run from the repo root:  uvicorn target_app.main:app --port 8000
Spec for the scanner:    http://localhost:8000/openapi.json
"""
from fastapi import Depends, FastAPI, HTTPException

from target_app.auth import Principal, require_login
from target_app.seed import ACCOUNTS, STATEMENTS, USERS

app = FastAPI(title="VulnBank", version="0.1.0")


@app.get("/health", tags=["public"])
def health():
    # Public on purpose: the scanner should see 200 for every role
    # here and NOT report it.
    return {"status": "ok"}


@app.get("/accounts/{account_id}", tags=["accounts"])
def get_account(account_id: int, user: Principal = Depends(require_login)):
    account = ACCOUNTS.get(account_id)
    if account is None:
        raise HTTPException(status_code=404, detail="Account not found")

    # VULNERABILITY (BOLA / OWASP API1): we checked that the caller is
    # logged in, but never that account["owner_id"] == user.user_id.
    # Any logged-in user can read any account by changing the ID.
    return account


@app.get("/accounts/{account_id}/statements", tags=["accounts"])
def get_statements(account_id: int, user: Principal = Depends(require_login)):
    account = ACCOUNTS.get(account_id)
    if account is None:
        raise HTTPException(status_code=404, detail="Account not found")

    # CORRECT (the control): only the owner or an admin may read this.
    # The scanner must stay silent here. If it flags this, it has a
    # false positive.
    if account["owner_id"] != user.user_id and not user.is_admin:
        raise HTTPException(status_code=403, detail="Not your account")
    return STATEMENTS[account_id]


@app.get("/admin/users", tags=["admin"])
def list_users(user: Principal = Depends(require_login)):
    # VULNERABILITY (BFLA / OWASP API5): this is an admin-only function,
    # but we only check "logged in", never "is_admin".
    return list(USERS.values())
