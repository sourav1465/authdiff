# AuthDiff

An OpenAPI-driven authorization scanner for REST APIs. It sends the same requests as several users and compares what each one gets back, to find:

- **BOLA / IDOR** (OWASP API1): a user reads or changes another user’s object by changing an ID.
- **BFLA** (OWASP API5): a user calls a function meant for another role, such as an admin endpoint.

A `200 OK` alone does not prove a bug, so AuthDiff needs ground truth. For BOLA it knows who owns each object. For BFLA you declare the allowed roles in a policy file. It also compares response bodies, so a `200` carrying an error message is not reported.

## How it works

```mermaid
flowchart LR
    A[openapi.json] --> B[Parse endpoints]
    B --> C[Build requests<br>seed IDs or freshly created objects]
    C --> D[Replay as each role]
    D --> E[Compare and classify]
    E --> F[Table / JSON / SARIF]
```

| Mode | What it sends | Object IDs come from |
|---|---|---|
| Default | `GET` only | `seed_ids` in the config |
| `--allow-writes` | Also `PUT`, `PATCH`, `DELETE` | Objects AuthDiff creates with `POST`, then deletes |

## Quick start

Needs Python 3.11 or newer (CI uses 3.12).

```bash
git clone https://github.com/sourav1465/authdiff.git
cd authdiff
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

The repo includes **VulnBank**, a deliberately vulnerable API to scan. Never expose it to a network you do not control.

```bash
# Terminal 1
uvicorn target_app.main:app --port 8000

# Terminal 2
python -m authdiff scan --spec http://localhost:8000/openapi.json --config config/authdiff.yaml
```

Expected results:

| Endpoint | Planted flaw | Reported in |
|---|---|---|
| `GET /accounts/{account_id}` | BOLA | both modes |
| `PUT /accounts/{account_id}` | BOLA (write) | `--allow-writes` |
| `GET /admin/users` | BFLA | both modes |
| `DELETE /accounts/{account_id}` | none (control) | not reported |
| `GET /accounts/{account_id}/statements` | none (control) | not reported |

That is 4 findings by default and 6 with `--allow-writes`.

## Options

| Option | Meaning |
|---|---|
| `--spec` | URL or path of the OpenAPI JSON (required) |
| `--config` | Path to the YAML config (required) |
| `--allow-writes` | Test write endpoints. **Changes data: test environments only** |
| `--format` | `table` (default), `json` or `sarif` |
| `--output` | Write the report to a file |
| `--fail-on` | `low`, `medium`, `high` or `critical` |

| Exit code | Meaning |
|---|---|
| `0` | Scan finished; nothing at or above `--fail-on` |
| `1` | A finding met the `--fail-on` threshold |
| `2` | Bad usage, or the scan or report failed |

## Configuration

```yaml
target_url: http://localhost:8000
roles:
  - {name: admin, token: token-admin}   # "admin" is treated as privileged
  - {name: user_a, token: token-user-a}
  - {name: user_b, token: token-user-b}
  - {name: guest, token: null}          # sends no Authorization header
policy:
  - {method: GET, path_pattern: /admin/users, allowed_roles: [admin]}
seed_ids:
  account_id:
    - {value: 1, owner: user_a}
    - {value: 2, owner: user_b}
```

The tokens in this repo are fake demo values. **Never commit real tokens.** The config does not read environment variables yet, so in CI generate the file from secrets at run time.

## Reproducing a finding

With `--allow-writes`, the test object is deleted after the scan. Each finding on such an object therefore lists a `POST` that creates a new one, then the exploit request. Put the returned ID in place of `<ID>`.

JSON and SARIF reports replace tokens with placeholders such as `<USER_B_TOKEN>`. **The table output prints real tokens**, so do not use it in shared CI logs.

## CI

[`.github/workflows/authdiff.yml`](.github/workflows/authdiff.yml) runs the tests, scans VulnBank, checks that the gate trips, and uploads SARIF to GitHub Code Scanning. Alerts from this workflow are the planted VulnBank flaws. Code Scanning is free for public repositories; private ones need GitHub Code Security.

## Tests

```bash
pip install pytest
python -m pytest
```

## Limitations

- Only single-ID paths under a collection `POST` are chained (not `/a/{x}/b/{y}`).
- Request bodies are generated from field types only, so strict validation (enums, formats, lengths) may reject them.
- Policy paths must match the spec’s path template exactly; there are no wildcards.
- Write findings rest on the status code and response body. No follow-up `GET` confirms that data changed.
- Cleanup assumes `DELETE /collection/{id}` works. Check the cleanup summary for leftovers.
- If only some requests get no response, the scan warns but can still exit `0`.
- `PATCH` is implemented but not tested against VulnBank.
- Newly created objects start with empty sub-resources (e.g., `[]` statements), which can hide a BOLA in `--allow-writes` mode. Run both default (seeded) and `--allow-writes` modes together.
- Cleanup assumes every `POST` creates a new resource; on "get-or-create" endpoints it could delete existing data, so only run `--allow-writes` against test environments.

A clean report means these checks found nothing, not that the API is secure. Only scan systems you are authorized to test.

## Screenshots

### Terminal Scan (`--allow-writes`)
![AuthDiff terminal scan](docs/screenshots/cli-scan.png)

### GitHub Code Scanning (SARIF 2.1.0)
![GitHub Code Scanning showing 6 AuthDiff alerts](docs/screenshots/code-scanning.png)

## Future work

Web dashboard, Discord/Telegram alerts, environment variables in the config, nested resources.

## License

Released under the [MIT License](LICENSE).