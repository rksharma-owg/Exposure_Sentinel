# Exposure Sentinel

**Authorized organizational exposure-monitoring agent that integrates with the official DeHashed Search API and Data Wells API.**

Exposure Sentinel monitors credential-exposure records for assets that your organization has explicitly verified and added to its monitoring scope. It is NOT a public person-search tool — every query is restricted to verified domains and an authorized investigation list, and every lookup requires an investigation reason or ticket number.

## Highlights

- **Secure first-run onboarding** — the DeHashed API key is collected through a masked input (CLI `getpass` or HTTPS password form), validated with a real authenticated request, and stored only in an approved secrets manager.
- **API key never leaves the backend.** It is never logged, never returned by any endpoint, never passed to the LLM agent, and never persisted to PostgreSQL, browser local storage, source code, or application logs.
- **Masked display only** — `dh_****8F2A`.
- **Fail-closed production mode** — if the API key, DB, or secrets backend is unavailable, the app returns 503 rather than running unprotected.
- **RBAC** — `admin`, `analyst`, `viewer` roles. Only admins may configure or replace API keys.
- **Immutable audit log** — every key lifecycle event (create / validate / replace / remove) is recorded with a masked + fingerprinted representation, never the key value.
- **Authorized scope enforcement** — DeHashed search results are filtered against the org's verified domains and authorized emails before being persisted or returned.
- **Redaction layer** — passwords, password hashes, SSNs, credit-card numbers, phone numbers, and other sensitive fields are masked or redacted before reaching the UI or the LLM agent.
- **Severity scoring** — credential exposure, privileged status, MFA status, breach recency, distinct Data Wells, and active-account status are combined into a 0-100 score and severity bucket.
- **Scheduled scans** — weekly Celery beat job scans every org with an active API key + verified scope.
- **DeHashed webhook ingestion** — HMAC-signed payloads supported.
- **Integrations** — Slack, Microsoft Teams, Jira, ServiceNow, Splunk, Microsoft Sentinel.
- **Interfaces** — REST API, CLI (`exposure-sentinel`), MCP server, responsive React dashboard.
- **OpenTelemetry + Prometheus** built in.

## Tech stack

Python 3.12 · FastAPI · PostgreSQL · SQLAlchemy 2 + Alembic · Redis + Celery · Pydantic v2 · React + TypeScript · Docker Compose · OpenTelemetry · Prometheus · pytest · GitHub Actions.

## Quick start (local dev)

```bash
cd /home/z/my-project/exposure-sentinel

# 1. Start infra (Postgres, Redis)
docker compose up -d postgres redis

# 2. Backend
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
export EXPOSURE_SENTINEL_ENVIRONMENT=development
export EXPOSURE_SENTINEL_DATABASE_URL="postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel"
export EXPOSURE_SENTINEL_REDIS_URL="redis://localhost:6379/0"
export EXPOSURE_SENTINEL_SECRETS_BACKEND=local_encrypted
export EXPOSURE_SENTINEL_LOCAL_SECRETS_PATH=/tmp/es-secrets.enc
# KEK auto-generated in dev mode; MUST be supplied in production.
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# 3. CLI first-run setup (masked input via getpass)
exposure-sentinel setup

# 4. Frontend
cd ../frontend
npm install
npm run dev   # http://localhost:5173
```

## CLI usage

```bash
$ exposure-sentinel setup

No DeHashed API key is configured.

Enter your DeHashed API key:
[hidden input]

Validating DeHashed API credentials…

Connection successful.
API key stored securely.
DeHashed monitoring is now enabled.
```

Other commands:

```bash
exposure-sentinel status               # show masked key + last validation
exposure-sentinel test-connection      # real authenticated request
exposure-sentinel remove-key           # disable all scans immediately
exposure-sentinel add-domain example.com
exposure-sentinel verify-domain 1
exposure-sentinel list-domains
exposure-sentinel scan --reason "TICKET-42"
```

## Web onboarding page

Visit `/setup` (or `/api-keys`) on the frontend. The page contains:

- DeHashed API Key field (password input)
- Show / hide key button
- Test Connection button
- Save Securely button
- Cancel button
- Link to where to obtain a DeHashed API key
- Clear connection status (success / sanitized error category)
- Last validation timestamp
- Never exposes the complete key after it is saved — only the masked form.

## Agent conversation flow

```
User: Check our company for exposed credentials.

Agent: No DeHashed API key is currently configured. Please enter your DeHashed
       API key to continue.
       [→ opens secure API-key setup page]

(after successful validation)

Agent: Your DeHashed connection is active. Before running a search, add and
       verify a company domain.
       [→ opens domain registration page]

(after domain verification)

Agent: The domain example.com is verified. Would you like to run an initial
       exposure scan?
```

The agent will **never** ask the user to paste the API key into the chat. In a terminal it uses `getpass`; in the web interface it routes to the masked password form.

## REST API

OpenAPI docs are auto-generated at `/api/docs` (Swagger) and `/api/redoc` (ReDoc).

Key endpoints:

| Method | Path                                    | Role    | Purpose                                   |
|--------|-----------------------------------------|---------|-------------------------------------------|
| POST   | `/api/v1/auth/login`                    | public  | Login, returns JWT                        |
| GET    | `/api/v1/dehashed/api-key`             | any     | Masked status (never the key value)       |
| POST   | `/api/v1/dehashed/api-key`             | admin   | Save new key (real validation)            |
| POST   | `/api/v1/dehashed/api-key/test`        | any     | Real authenticated test request           |
| PUT    | `/api/v1/dehashed/api-key`             | admin   | Replace key                               |
| DELETE | `/api/v1/dehashed/api-key`             | admin   | Remove key (disables all scans)           |
| GET    | `/api/v1/domains`                       | any     | List registered domains                   |
| POST   | `/api/v1/domains`                       | admin   | Register + create DNS TXT challenge       |
| POST   | `/api/v1/domains/{id}/verify`          | any     | Verify DNS TXT challenge                  |
| POST   | `/api/v1/domains/authorized-emails`    | admin+  | Add email to investigation allowlist      |
| POST   | `/api/v1/scans`                         | admin+  | Run a scan                                |
| GET    | `/api/v1/scans/{id}/records`           | any     | Redacted exposure records                 |
| POST   | `/api/v1/agent/chat`                    | any     | Conversational agent                      |
| GET    | `/api/v1/mcp/tools`                     | any     | MCP tool definitions                      |
| POST   | `/api/v1/mcp/tools/{name}`             | any     | Invoke MCP tool                           |

## MCP tools

See `app/mcp/server.py` for full definitions. The following tools are exposed to LLM agents:

- `configure_dehashed_api_key` — opens secure onboarding channel (never receives the key)
- `validate_dehashed_connection` — real authenticated request
- `replace_dehashed_api_key` — opens secure replace channel
- `remove_dehashed_api_key` — disables scans
- `get_dehashed_connection_status` — masked status
- `register_domain` — admin only
- `verify_domain`
- `search_authorized_domain` — scope-filtered, redacted results only
- `search_authorized_email` — must be on authorized list
- `list_data_wells`
- `get_data_well_metadata`
- `compare_with_previous_scan`
- `calculate_exposure_risk`
- `create_incident`
- `send_security_alert`

**The LLM never receives**: the DeHashed API key, plaintext passwords, raw DeHashed responses, or full sensitive PII. A deterministic authorization, policy, and redaction layer sits between DeHashed and the agent.

## Secrets backends

Select one via `EXPOSURE_SENTINEL_SECRETS_BACKEND`:

| Backend          | Use case                                             | Example env file                                |
|------------------|------------------------------------------------------|-------------------------------------------------|
| `local_encrypted`| Single-host deploys (encrypted file at rest)         | `deploy/secrets/.env.local_encrypted.example`   |
| `env`            | Dev only                                             | `deploy/secrets/.env.env.example`               |
| `docker_secret`  | Docker Swarm / Compose secrets                       | `deploy/secrets/.env.docker_secret.example`     |
| `k8s_secret`     | Kubernetes mounted secret                            | `deploy/secrets/.env.k8s_secret.example`        |
| `aws_sm`         | AWS Secrets Manager                                  | `deploy/secrets/.env.aws_sm.example`            |
| `azure_kv`       | Azure Key Vault                                      | `deploy/secrets/.env.azure_kv.example`          |
| `gcp_sm`         | Google Secret Manager                                | `deploy/secrets/.env.gcp_sm.example`            |
| `vault`          | HashiCorp Vault KV v2                                | `deploy/secrets/.env.vault.example`             |

API keys are NEVER stored in PostgreSQL, browser local storage, source code, committed config files, or application logs.

## Testing

```bash
cd backend
pytest -q
```

All DeHashed API calls in the test suite are mocked via `respx`. No real network calls are made. Mocked fixtures are clearly labeled as test-only — production mode never simulates a successful API connection.

## Production deployment

See `docker-compose.yml` for a complete reference deployment. Required environment variables:

- `EXPOSURE_SENTINEL_MASTER_KEK` — 32-byte url-safe base64 Fernet key
- `EXPOSURE_SENTINEL_JWT_SECRET` — long random secret
- `EXPOSURE_SENTINEL_SECRETS_BACKEND` — one of the values above
- `EXPOSURE_SENTINEL_DATABASE_URL`, `EXPOSURE_SENTINEL_REDIS_URL`

In production, `EXPOSURE_SENTINEL_FAIL_CLOSED=true` is enforced automatically. The readiness probe (`/readyz`) returns 503 if the database, secrets backend, or API key is unavailable.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- OpenAPI spec: `/api/openapi.json` (served by the backend at runtime)
