# Exposure Sentinel

**Authorized organizational exposure-monitoring agent that integrates with the official DeHashed Search API and Data Wells API.**

[![CI](https://github.com/rksharma-owg/Exposure_Sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/rksharma-owg/Exposure_Sentinel/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Exposure Sentinel monitors credential-exposure records for assets that your organization has explicitly verified and added to its monitoring scope. It is NOT a public person-search tool — every query is restricted to verified domains and an authorized investigation list, and every lookup requires an investigation reason or ticket number.

The **CLI is the primary interface**. A web UI is included as an optional `server` command.

## Quick start

```bash
# 1. Install
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 2. First-run secure setup (masked input via getpass)
exposure-sentinel setup

# 3. Add & verify a domain
exposure-sentinel domains add example.com
# → publishes DNS TXT challenge → wait for propagation →
exposure-sentinel domains verify 1

# 4. Run a scan
exposure-sentinel scan --reason "Quarterly audit TICKET-42"

# 5. View results
exposure-sentinel history
exposure-sentinel records <scan-id>

# 6. Export to any format
exposure-sentinel export <scan-id> --format pdf --out report.pdf
exposure-sentinel export <scan-id> --format xlsx --out report.xlsx
exposure-sentinel export <scan-id> --format sarif --out report.sarif
```

## CLI command reference

| Command                                     | Purpose                                                       |
|---------------------------------------------|---------------------------------------------------------------|
| `setup`                                     | First-run secure API-key onboarding wizard (masked input)     |
| `status`                                    | Show masked configuration status                              |
| `test`                                      | Run a REAL authenticated request to DeHashed                  |
| `version`                                   | Show version                                                  |
| `keys list` / `add` / `remove` / `replace`  | API-key lifecycle management                                  |
| `keys test`                                 | Alias for `test`                                              |
| `domains list` / `add` / `verify` / `remove`| Domain registration & DNS TXT verification                    |
| `emails list` / `add` / `remove`            | Authorized investigation email allowlist (reason mandatory)   |
| `search --domain X --reason R`              | Search exposure records for a verified domain                 |
| `search --email X --reason R`               | Search exposure records for an authorized email               |
| `scan --reason R`                           | Run an exposure scan against the verified scope               |
| `history`                                   | List recent scans                                             |
| `records <scan-id>`                         | List exposure records from a scan                             |
| `incidents [scan-id]`                       | List incidents and remediation recommendations                |
| `audit`                                     | View immutable audit log                                      |
| `export <scan-id> --format F --out PATH`    | Export scan results                                           |
| `integrations list`                         | List configured integration adapters                          |
| `integrations test`                         | Send a test alert to all configured integrations              |
| `config show` / `config set KEY VALUE`      | View / edit CLI configuration                                 |
| `server`                                    | (Optional) Run the FastAPI server + web UI                    |

### Export formats

| Format      | Use case                                              |
|-------------|-------------------------------------------------------|
| `json`      | Full structured JSON (programmatic consumption)       |
| `csv`       | Flat CSV (one row per record) — Excel/Sheets import   |
| `html`      | Styled standalone HTML report (browser-openable)      |
| `pdf`       | Printable PDF report with severity color-coding       |
| `xlsx`      | Multi-sheet Excel workbook (Summary + Records + Inc.) |
| `markdown`  | Markdown report (Jira / Confluence / GitHub tickets)  |
| `sarif`     | SARIF 2.1.0 (SIEM / code-scanning consumers)          |

Example:

```bash
exposure-sentinel export c547e008 --format xlsx --out ~/reports/q4-scan.xlsx
exposure-sentinel export c547e008 --format sarif --out ./scan.sarif
exposure-sentinel export c547e008 --format markdown --out ./scan.md
```

## Secure first-run flow

The first time you run `exposure-sentinel setup`:

```
$ exposure-sentinel setup

╭────────────────────────────────────────────────────────╮
│ Exposure Sentinel                                      │
│ Authorized organizational exposure monitoring · v1.0.0 │
╰────────────────────────────────────────────────────────╯
ℹ Checking for existing DeHashed API key…
ℹ No DeHashed API key is configured.
ℹ The key will be validated with a real authenticated request to DeHashed.
ℹ It will never be printed back, logged, or shared with the LLM agent.

Enter your DeHashed API key: ************
ℹ Validating DeHashed API credentials…
✓ Connection successful.
✓ API key stored securely.
✓ DeHashed monitoring is now enabled.
ℹ Configured key: dh_****cdef
```

If validation fails, you get a sanitized error category:

```
✗ Connection failed: Invalid or unauthorized API key.
   Please verify your DeHashed subscription and enter a valid key.
! Error category: invalid_api_key
```

Sanitized error categories: `invalid_api_key`, `unauthorized`, `subscription_or_quota`, `rate_limit_exceeded`, `network_failure`, `dehashed_service_unavailable`, `bad_query`, `unknown`.

## Security guarantees

- **The DeHashed API key is NEVER**: printed, logged, returned by any API endpoint, persisted to PostgreSQL, stored in browser local storage, committed to source code, or passed to the LLM agent.
- **Masked display only** — `dh_****8F2A`.
- **Stored only** in an approved secrets manager (local encrypted file, Docker secret, K8s secret, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, or HashiCorp Vault).
- **Envelope encryption** at rest (KEK + DEK via Fernet / AES-128-CBC + HMAC-SHA256).
- **Fail-closed production mode** — if the API key, DB, or secrets backend is unavailable, the app returns 503 rather than running unprotected.
- **RBAC** — `admin`, `analyst`, `viewer` roles. Only admins may configure or replace API keys.
- **Immutable audit log** — every key lifecycle event (create / validate / replace / remove / test-connection) is recorded with a masked + fingerprinted representation, never the key value.
- **Authorized scope enforcement** — DeHashed search results are filtered against the org's verified domains and authorized emails before being persisted or returned.
- **Redaction layer** — passwords, password hashes, SSNs, credit-card numbers, phone numbers, and other sensitive fields are masked or redacted before reaching the UI, CLI output, exported files, or the LLM agent.
- **Query injection prevention** — the DeHashed query DSL is validated against an allow-list of fields and character patterns.
- **Rate limiting** — per-user and per-organization, Redis-backed (when running in server mode).

## Standalone vs. server mode

The CLI runs in three modes (selectable via `EXPOSURE_SENTINEL_MODE` env var or `~/.exposure-sentinel/config.toml`):

| Mode        | Description                                                                              |
|-------------|------------------------------------------------------------------------------------------|
| `standalone`| Pure CLI, no external services. Uses SQLite at `~/.exposure-sentinel/sentinel.db` and the local encrypted secrets store. **Default.** |
| `server`    | Connects to a remote Exposure Sentinel REST API server. All operations proxy through.   |
| `embedded`  | Runs the FastAPI app in-process (mainly for development).                                |

## Secrets backends

Select via `EXPOSURE_SENTINEL_SECRETS_BACKEND`:

| Backend          | Use case                                             | Example env file                                |
|------------------|------------------------------------------------------|-------------------------------------------------|
| `local_encrypted`| Single-host / CLI deploys (encrypted file at rest)   | `deploy/secrets/.env.local_encrypted.example`   |
| `env`            | Dev only                                             | `deploy/secrets/.env.env.example`               |
| `docker_secret`  | Docker Swarm / Compose secrets                       | `deploy/secrets/.env.docker_secret.example`     |
| `k8s_secret`     | Kubernetes mounted secret                            | `deploy/secrets/.env.k8s_secret.example`        |
| `aws_sm`         | AWS Secrets Manager                                  | `deploy/secrets/.env.aws_sm.example`            |
| `azure_kv`       | Azure Key Vault                                      | `deploy/secrets/.env.azure_kv.example`          |
| `gcp_sm`         | Google Secret Manager                                | `deploy/secrets/.env.gcp_sm.example`            |
| `vault`          | HashiCorp Vault KV v2                                | `deploy/secrets/.env.vault.example`             |

## Tech stack

Python 3.12 · FastAPI · PostgreSQL (or SQLite in standalone mode) · SQLAlchemy 2 + Alembic · Redis + Celery · Pydantic v2 · Typer + Rich (CLI) · React + TypeScript (optional web UI) · Docker Compose · OpenTelemetry · Prometheus · pytest · GitHub Actions.

## Architecture

```
                   ┌─────────────────────────────────────────┐
                   │             Analyst / Admin             │
                   └────────┬────────────────────────┬───────┘
                            │ CLI (Typer+Rich)       │ HTTPS (optional)
                            ▼                        ▼
                ┌──────────────────────┐   ┌──────────────────────┐
                │ exposure-sentinel    │   │   React + TS frontend │
                │ (primary interface)  │   │  (optional server)    │
                └──────────┬───────────┘   └──────────┬────────────┘
                           │                          │
                           ▼                          ▼
                ┌────────────────────────────────────────────┐
                │              FastAPI backend                │
                │   API · Agent · MCP · Service layer         │
                │   ApiKeyService · DomainVerification        │
                │   ExposureScanner · SeverityEngine          │
                │   DehashedClient (ONLY caller of DeHashed)  │
                │   Redaction + RBAC + rate-limit + audit     │
                └───────────┬─────────────────────────────────┘
                            │
              ┌─────────────┼─────────────────────┐
              ▼             ▼                     ▼
        ┌──────────┐  ┌──────────┐         ┌──────────────┐
        │ Secrets  │  │ Postgres │         │    Redis     │
        │ store    │  │ / SQLite │         │ (rate-limit, │
        │ (KEK-    │  │ (audit,  │         │  Celery)     │
        │ wrapped) │  │ scans)   │         │              │
        └──────────┘  └──────────┘         └──────────────┘
                            │
                            ▼
                   https://api.dehashed.com
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for full details.

## Agent conversation flow (when used with an LLM)

```
User: Check our company for exposed credentials.

Agent: No DeHashed API key is currently configured. Please enter your DeHashed
       API key to continue.
       [→ opens secure API-key setup wizard]

(after successful validation)

Agent: Your DeHashed connection is active. Before running a search, add and
       verify a company domain.
       [→ opens domain registration flow]

(after domain verification)

Agent: The domain example.com is verified. Would you like to run an initial
       exposure scan?
```

The agent will **never** ask the user to paste the API key into the chat. In the CLI it uses `getpass`; in the web interface it routes to the masked password form. The LLM never receives: complete API keys, plaintext passwords, raw DeHashed responses, or full sensitive PII.

## Integrations

Slack · Microsoft Teams · Jira · ServiceNow · Splunk · Microsoft Sentinel. Each is independently toggleable via env vars / secrets manager references.

## Testing

```bash
cd backend
pytest -q
```

All DeHashed API calls in the test suite are mocked via `respx`. No real network calls are made. Production mode never simulates a successful API connection.

## Production deployment

See `docker-compose.yml` for a complete reference deployment. Required environment variables:

- `EXPOSURE_SENTINEL_MASTER_KEK` — 32-byte url-safe base64 Fernet key
- `EXPOSURE_SENTINEL_JWT_SECRET` — long random secret
- `EXPOSURE_SENTINEL_SECRETS_BACKEND` — one of the values above
- `EXPOSURE_SENTINEL_DATABASE_URL`, `EXPOSURE_SENTINEL_REDIS_URL` (for server mode)

In production, `EXPOSURE_SENTINEL_FAIL_CLOSED=true` is enforced automatically. The readiness probe (`/readyz`) returns 503 if the database, secrets backend, or API key is unavailable.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- OpenAPI spec: `/api/openapi.json` (served by the backend in server mode)

## License

Apache-2.0
