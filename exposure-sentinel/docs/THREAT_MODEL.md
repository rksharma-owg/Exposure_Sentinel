# Threat Model — Exposure Sentinel

## Scope

This threat model covers the Exposure Sentinel backend, frontend, CLI, MCP server, and the integration with the DeHashed Search API. It is intended to guide review and ongoing hardening; it is not a formal STRIDE report.

## Assets

| Asset                              | Sensitivity | Where stored                                       |
|------------------------------------|-------------|----------------------------------------------------|
| DeHashed API key                   | Critical    | Secrets store only (envelope-encrypted at rest)    |
| DeHashed raw API responses         | High        | In-memory only during request; never persisted raw |
| Normalized exposure records        | High        | PostgreSQL (masked sensitive fields only)          |
| User passwords                     | High        | bcrypt hash in PostgreSQL                           |
| JWT signing secret                 | Critical    | Env var / secrets store                            |
| Master KEK                         | Critical    | Env var / KMS (never on disk in plaintext)         |
| Audit log                          | Medium      | PostgreSQL (no key values)                         |
| Verified domain names / authorized emails | Medium | PostgreSQL                                    |

## Trust boundaries

1. Internet → Load balancer → Frontend (nginx)
2. Frontend → Backend (FastAPI)
3. Backend → DeHashed API
4. Backend → Secrets store
5. Backend → MCP / LLM agent
6. Backend → Postgres / Redis

## Threats & mitigations

### T1. API key leakage via logs

**Risk:** A developer logs the key by accident.

**Mitigations:**
- `SecretScrubberFilter` rewrites any string matching `dh_[A-Za-z0-9_-]{20,}` or known registered secret values to `[REDACTED]` before it leaves the process.
- Structured logging via `structlog` enforces JSON output; the scrubber is registered on the root logger.
- Runtime secrets are registered for scrubbing at load time via `register_secret_for_scrubbing`.
- Code review checklist item: "no `key`, `token`, `secret`, `password` in log calls".

### T2. API key leakage via API response

**Risk:** An endpoint returns the key in plaintext.

**Mitigations:**
- No endpoint has a schema field for the plaintext key. `ApiKeyStatus` contains only `masked`, `last_validated_at`, `last_validation_status`.
- `ApiKeyInput` (request schema) is only used inbound; the response schema for the same route is `ApiKeyStatus`.
- Integration tests assert that the plaintext never appears in API responses.

### T3. API key leakage via database

**Risk:** Key stored in PostgreSQL.

**Mitigations:**
- The `dehashed_api_key_refs` table has columns for `masked` and `fingerprint` only. No `key_value` column exists.
- Alembic migration `0001_initial` defines the schema — there is no plaintext column to add data to.
- The secrets store is the ONLY component that writes the key, and it never writes to PostgreSQL.

### T4. API key leakage to LLM agent

**Risk:** The MCP tool handler forwards the key to the model.

**Mitigations:**
- The MCP `configure_dehashed_api_key` and `replace_dehashed_api_key` handlers do NOT accept a key parameter. They return a message instructing the user to use the secure onboarding form.
- The `validate_dehashed_connection` handler calls `ApiKeyService.test_connection`, which loads the key from the secrets store internally — the key never crosses the MCP boundary.
- Tool output schemas never include the key.

### T5. Unauthorized search (out-of-scope queries)

**Risk:** An analyst searches for an arbitrary person.

**Mitigations:**
- `search_authorized_domain` checks that the domain is `VERIFIED` for the org. If not, returns 403.
- `search_authorized_email` checks that the email is on the `authorized_emails` allow-list. If not, returns 403.
- `filter_to_authorized_scope` post-filters DeHashed responses against verified domains + authorized emails, dropping any record whose email/domain does not match.
- Adding an email to the allow-list requires an `investigation_reason` (≥3 chars).
- `DehashedClient._validate_query` rejects queries containing fields outside the allow-list (`email`, `username`, `domain`, `ip`, `name`, `phone`, `vin`, `address`, `breach`, `database_name`, `hashed_password`, `password`), preventing injection of arbitrary field lookups.
- Query character whitelist blocks SQL-injection-style payloads.

### T6. Privilege escalation

**Risk:** A viewer or analyst configures the API key.

**Mitigations:**
- `require_roles(Role.ADMIN)` FastAPI dependency on every write endpoint for API keys and domain registration.
- JWT includes `roles` claim; `get_principal` validates the user is still a member of the org on every request.
- 403 returns a generic "Insufficient role" message; no role enumeration.

### T7. Brute-force / abuse

**Risk:** Attacker hammers the API.

**Mitigations:**
- Per-user and per-org rate limits (Redis-backed) on every API endpoint.
- 429 with `Retry-After` header.
- Login returns generic "Invalid credentials" — does not leak whether email exists.
- bcrypt password hashing.

### T8. Loss of credentials at rest

**Risk:** Disk / backup theft exposes the key.

**Mitigations:**
- Secrets store uses envelope encryption: plaintext key encrypted with a DEK, DEK encrypted with the KEK, KEK supplied via env var (in production) or fetched from KMS.
- The on-disk local encrypted store file (`secrets.enc`) contains only ciphertext + wrapped DEK.
- Test `test_local_store_file_is_encrypted_at_rest` asserts the plaintext does not appear on disk.
- KEK rotation: re-encrypt the wrapped DEKs with the new KEK (operational procedure).

### T9. Fail-open in production

**Risk:** A dependency fails and the app continues serving in an unsafe state.

**Mitigations:**
- `Settings.fail_closed` is forced `True` in production via validator.
- `/readyz` returns 503 if the database or secrets store is unavailable.
- `ExposureScanner.run` raises if no verified scope exists; `POST /api/v1/scans` returns 400.
- `DehashedConnector` returns no records (not an empty success) if the API key is missing.

### T10. Sensitive data retention

**Risk:** Raw API responses accumulate indefinitely.

**Mitigations:**
- Raw responses are NEVER persisted. Only normalized `ExposureRecord` rows are.
- Sensitive fields on those rows are masked at write time.
- Daily Celery beat job deletes records older than `Organization.retention_days`.

### T11. Domain verification bypass

**Risk:** Attacker claims a domain they don't own.

**Mitigations:**
- DNS TXT challenge with a 32-byte random token.
- `DomainVerificationService._check_txt` resolves the TXT record via `dnspython` and requires an exact match.
- Challenge expires after `domain_verification_ttl_seconds` (default 1 hour).
- Status flips to `failed` after a failed attempt; admin must re-register to retry.

### T12. Webhook forgery

**Risk:** Attacker sends a fake DeHashed webhook.

**Mitigations:**
- HMAC-SHA256 signature verified against a shared secret stored in the secrets store.
- `hmac.compare_digest` used to prevent timing attacks.
- Webhooks disabled by default (`EXPOSURE_SENTINEL_ENABLE_DEHASHED_WEBHOOKS=false`).

### T13. Audit log tampering

**Risk:** Attacker modifies audit events.

**Mitigations:**
- Audit rows are append-only by convention; no UPDATE endpoint exists.
- Recommend: enable Postgres row-level security or WORM storage on the `audit_events` table in production.
- The audit service never receives the plaintext key — only masked + fingerprinted forms are stored.

### T14. Supply-chain compromise of DeHashed API

**Risk:** DeHashed returns malicious data (e.g., XSS payloads in `database_name`).

**Mitigations:**
- All DeHashed responses are parsed through Pydantic models with `extra="allow"` but field access is typed.
- The React frontend renders fields as text content (no `dangerouslySetInnerHTML`).
- The redaction layer applies regex scrubbing for SSNs, credit cards, and phone numbers in any string field.

## Residual risks

- The KEK is a single point of compromise. In production we strongly recommend sourcing it from a real KMS (AWS KMS / Azure Key Vault / GCP KMS / Vault Transit) instead of an env var.
- bcrypt is intentionally slow on login; consider a separate rate-limited auth service under heavy load.
- DeHashed's own API behavior (response shape, error codes) may change; the typed client includes a fallback that maps unknown HTTP statuses to `DehashedErrorCategory.UNKNOWN`.

## Operational checklist

- [ ] KEK supplied via env var or KMS — not auto-generated.
- [ ] JWT secret is a long random value.
- [ ] Secrets backend is NOT `env` in production.
- [ ] `EXPOSURE_SENTINEL_FAIL_CLOSED=true` (enforced in production anyway).
- [ ] HTTPS termination at the load balancer; HTTP redirects to HTTPS.
- [ ] Postgres `audit_events` table protected (RLS or WORM).
- [ ] DeHashed webhook secret rotated quarterly if webhooks are enabled.
- [ ] Backups of `secrets.enc` (if using `local_encrypted`) are encrypted with a separate key.
- [ ] Monitoring alerts on 503 spikes from `/readyz`.
