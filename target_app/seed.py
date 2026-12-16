"""Fixed demo data. IDs never change so scanner config can hard-code them."""
import itertools

USERS: dict[int, dict] = {
    1: {"id": 1, "username": "admin", "email": "admin@vulnbank.local", "role": "admin"},
    2: {"id": 2, "username": "alice", "email": "alice@vulnbank.local", "role": "user"},
    3: {"id": 3, "username": "bob", "email": "bob@vulnbank.local", "role": "user"},
}

# owner_id says which user owns the account. The scanner uses this fact
# as its "oracle": if the owner is alice, only alice (or admin) should
# be able to see or change it.
ACCOUNTS: dict[int, dict] = {
    1: {"id": 1, "owner_id": 2, "nickname": "Alice Savings",
        "iban": "VB00ALICE0001", "balance": 52000.50},
    2: {"id": 2, "owner_id": 3, "nickname": "Bob Savings",
        "iban": "VB00BOB00002", "balance": 1300.00},
}

STATEMENTS: dict[int, list[dict]] = {
    1: [
        {"date": "2026-11-01", "description": "Salary", "amount": 50000.00},
        {"date": "2026-11-05", "description": "Rent", "amount": -18000.00},
    ],
    2: [
        {"date": "2026-11-02", "description": "Freelance", "amount": 4000.00},
        {"date": "2026-11-09", "description": "Groceries", "amount": -2700.00},
    ],
}

# A counter (not max(ids)+1) so a deleted account's ID is never reused.
# Reuse would confuse ID chaining: a stale ID could suddenly point at a
# different object.
_account_id_counter = itertools.count(start=3)


def new_account_id() -> int:
    return next(_account_id_counter)
