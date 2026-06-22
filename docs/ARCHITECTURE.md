# Architecture

## Component overview

```
                   ┌─────────────────────────────────────────┐
                   │                User / Admin             │
                   └────────┬────────────────────────┬───────┘
                            │ CLI                    │ HTTPS
                            ▼                        ▼
                ┌──────────────────────┐   ┌──────────────────────┐
                │  exposure-sentinel   │   │   React + TS frontend │
                │      (Typer CLI)     │   │  (Vite + Tailwind)    │
                └──────────┬───────────┘   └──────────┬────────────┘
                           │                          │
                           │   ┌──────────────────────┘
                           │   │
                           ▼   ▼
                ┌────────────────────────────────────────────┐
                │              FastAPI backend                │
                │  ┌─────────┐  ┌──────────┐  ┌───────────┐   │
                │  │  API    │  │  Agent   │  │   MCP     │   │
                │  │ routes  │  │  route   │  │  server   │   │
                │  └────┬────┘  └────┬─────┘  └─────┬─────┘   │
                │       │            │              │         │
                │       ▼            ▼              ▼         │
                │  ┌─────────────────────────────────────────┐│
                │  │  Service layer                          ││
                │  │  ApiKeyService · DomainVerification     ││
                │  │  ExposureScanner · SeverityEngine       ││
                │  └─────────────────────────────────────────┘│
                │       │                                    │
                │       ▼                                    │
                │  ┌────────────────┐  ┌──────────────────┐  │
                │  │ DehashedClient │  │  Redaction +     │  │
                │  │ (typed, the    │  │  RBAC + rate     │  │
                │  │  ONLY caller)  │  │  limit + audit   │  │
                │  └────────┬───────┘  └──────────────────┘  │
                └───────────┼─────────────────────────────────┘
                            │
              ┌─────────────┼─────────────────────┐
              ▼             ▼                     ▼
        ┌──────────┐  ┌──────────┐         ┌──────────────┐
        │ Secrets  │  │ Postgres │         │    Redis     │
        │ store    │  │  (audit, │         │ (rate-limit, │
        │ (KEK-    │  │ scans,   │         │  Celery)     │
        │ wrapped) │  │ domains) │         │              │
        └──────────┘  └──────────┘         └──────────────┘
              ▲
              │ holds plaintext API key in memory only during
              │ a single outbound request
              │
        ┌─────┴──────┐   pluggable: local_encrypted | env | docker | k8s
        │ KMS / Vault│                | aws_sm | azure_kv | gcp_sm | vault
        └────────────┘

                ┌─────────────────────────────────────────┐
                │           Integrations (outbound)       │
                │ Slack · Teams · Jira · ServiceNow       │
                │ Splunk · Microsoft Sentinel             │
                └─────────────────────────────────────────┘
```

## Trust boundaries

1. **User → Frontend**: HTTPS. Password field for API key. Key is held in browser memory only until "Save Securely" is clicked, then dropped.
2. **Frontend → Backend**: HTTPS. JWT bearer auth. RBAC enforced on every write endpoint.
3. **Backend → DeHashed**: HTTPS. Authorization header carries the Bearer key. Key is fetched from the secrets store per request, never cached in module-level state.
4. **Backend → Secrets store**: in-process. The store returns the plaintext key only to the `DehashedClient` instance that lives for one request.
5. **Backend → LLM agent (MCP)**: the MCP handlers NEVER receive the API key. Tool inputs are non-sensitive identifiers (domain names, scan IDs, investigation reasons). Outputs are redacted + scope-filtered before reaching the model.

## Data model summary

- `organizations` — top-level tenant.
- `users` / `user_organizations` — RBAC (admin / analyst / viewer).
- `verified_domains` + `domain_verification_challenges` — DNS TXT ownership proof.
- `authorized_emails` — investigation allow-list with mandatory reason.
- `dehashed_api_key_refs` — masked + fingerprinted key reference (NEVER the value).
- `scans` — scan metadata + status.
- `exposure_records` — normalized, deduplicated, masked records. Raw API responses are NOT persisted long-term.
- `incidents` — generated when CRITICAL/HIGH findings exist; includes recommendations.
- `audit_events` — immutable audit trail for all sensitive operations.

## Lifecycle of an API key

1. Admin clicks "Configure API key" in the UI or runs `exposure-sentinel setup`.
2. The masked input form posts the plaintext key to `POST /api/v1/dehashed/api-key`.
3. `ApiKeyService.save_key` immediately calls `DehashedClient.validate_key()` with the key. This makes a REAL authenticated request to `https://api.dehashed.com/search` — never simulated.
4. If validation succeeds, the key is pushed into the secrets store (envelope-encrypted at rest). The DB row stores ONLY the masked form + a truncated SHA-256 fingerprint.
5. An audit event is recorded with the masked + fingerprinted forms.
6. The HTTP response returns ONLY the masked form.
7. The frontend clears the key from memory.

## Lifecycle of a scan

1. Analyst (or admin) hits `POST /api/v1/scans` with a mandatory `investigation_reason`.
2. `ExposureScanner` loads the org's verified domains + authorized emails.
3. For each scoped domain, `DehashedConnector.search_domain` is called. The connector fetches the API key from the secrets store, calls `DehashedClient.search`, receives raw entries, filters them against the authorized scope, and applies the redaction layer.
4. Records are deduplicated by fingerprint, diffed against the previous successful scan to flag `is_new`, and severity-scored.
5. `ExposureRecord` rows are persisted (masked only). Raw responses are discarded.
6. If any CRITICAL/HIGH findings exist, an `Incident` is auto-created with recommendations.
7. Integrations fan-out alerts.

## Scheduling

Celery beat runs:
- `scheduled_scan_all_orgs` — weekly, for every org with an active API key + verified scope.
- `purge_raw_responses` — daily, deletes `ExposureRecord` rows older than `Organization.retention_days`.

## Observability

- Structured JSON logs (structlog) with secret-scrubbing filter.
- OpenTelemetry traces exported via OTLP.
- Prometheus metrics at `/metrics`.
- `/healthz` and `/readyz` (fail-closed readiness check).
