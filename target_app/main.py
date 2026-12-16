"""VulnBank: an INTENTIONALLY vulnerable API. Never deploy this publicly.

Run from the repo root:  uvicorn target_app.main:app --port 8000
Spec for the scanner:    http://localhost:8000/openapi.json

State lives in memory, so restarting the server restores the seed data
(important after DELETE routes have run).
"""
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from target_app.auth import Principal, require_login
from target_app.seed import ACCOUNTS, STATEMENTS, USERS, new_account_id

app = FastAPI(title="VulnBank", version="0.2.0")


class AccountCreate(BaseModel):
    nickname: str  # required: lets the scanner learn which fields POST needs


class AccountUpdate(BaseModel):
    nickname: str | None = None
    balance: float | None = None


def get_account_or_404(account_id: int) -> dict:
    account = ACCOUNTS.get(account_id)
    if account is None:
        raise HTTPException(status_code=404, detail="Account not found")
    return account


@app.get("/health", tags=["public"])
def health():
    # Public on purpose: the scanner should see 200 for every role
    # here and NOT report it.
    return {"status": "ok"}


@app.post("/accounts", status_code=201, tags=["accounts"])
def create_account(body: AccountCreate, user: Principal = Depends(require_login)):
    # Correct: the owner comes from the caller's TOKEN, never from the
    # request body. (Letting clients send owner_id would be a different
    # flaw, "mass assignment".)
    account_id = new_account_id()
    account = {
        "id": account_id,
        "owner_id": user.user_id,
        "nickname": body.nickname,
        "iban": f"VB00NEW{account_id:05d}",
        "balance": 0.0,
    }
    ACCOUNTS[account_id] = account
    STATEMENTS[account_id] = []  # so /statements works for new accounts
    return account


@app.get("/accounts/{account_id}", tags=["accounts"])
def get_account(account_id: int, user: Principal = Depends(require_login)):
    account = get_account_or_404(account_id)

    # VULNERABILITY (BOLA / OWASP API1): we checked that the caller is
    # logged in, but never that account["owner_id"] == user.user_id.
    # Any logged-in user can read any account by changing the ID.
    return account


@app.put("/accounts/{account_id}", tags=["accounts"])
def update_account(
    account_id: int, body: AccountUpdate, user: Principal = Depends(require_login)
):
    account = get_account_or_404(account_id)

    # VULNERABILITY (BOLA, write variant): same missing ownership check as
    # get_account, but now the attacker can MODIFY someone else's data,
    # including the balance. Writes are usually worse than reads.
    # (Fields are optional, so this behaves like PATCH; kept as PUT on
    # purpose.)
    changes = body.model_dump(exclude_unset=True)
    account.update(changes)
    return account


@app.delete("/accounts/{account_id}", status_code=204, tags=["accounts"])
def delete_account(account_id: int, user: Principal = Depends(require_login)):
    account = get_account_or_404(account_id)

    # CORRECT (a control): only the owner or an admin may delete. The
    # scanner must stay silent on this endpoint.
    if account["owner_id"] != user.user_id and not user.is_admin:
        raise HTTPException(status_code=403, detail="Not your account")

    del ACCOUNTS[account_id]
    STATEMENTS.pop(account_id, None)


@app.get("/accounts/{account_id}/statements", tags=["accounts"])
def get_statements(account_id: int, user: Principal = Depends(require_login)):
    account = get_account_or_404(account_id)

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
