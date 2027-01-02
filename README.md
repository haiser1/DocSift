# DocSift

**Multimodal Document Sanitizer Gateway for AI Agents & RAG** — drop-in Content Disarm & Reconstruction (CDR) plus a prompt-injection shield before untrusted documents reach a RAG pipeline or AI agent.

See `AGENTS.md` and `implementation_plan.md` for the binding architecture, security invariants, and full roadmap.

## Status: Phase 1 complete; backend and worker job lifecycle implemented

Phase 1 delivers the foundation and auth layer, plus Phase 2 upload intake, job read/stream/artifact APIs, and worker queue infrastructure:

- Monorepo scaffolding, `docker-compose.yml` (Go gateway, Python worker placeholder, PostgreSQL, Redis), SQL migrations.
- Go `chi` gateway with `healthz` / `readyz` and 30-second read/write HTTP timeouts.
- Google OAuth 2.0 (state + PKCE) + short-lived (15m) HS256 access JWT cookie, rotating SHA-256-hashed refresh tokens (7d).
- API key management (`ds_live_<prefix8>_<secret>`); only SHA-256 hashes are stored, plaintext is shown once.
- Redis fixed-window rate limiter (hashed IP keys for auth, per-key RPM for API key auth).
- Cloudflare R2 storage adapter with automatic local-disk fallback (+ structured warning) and a 15-minute TTL sweeper for expired jobs.
- Upload intake: `POST /v1/demo/sanitize` (public, per-IP limited, multipart or built-in samples) and `POST /v1/sanitize` (JWT or API key with `sanitize:write`). Magic-byte validation, PDF page parsing, raw object storage, job row persistence, metadata-only Redis Stream enqueue, and six embedded demo samples seeded at startup.
- Job reads and management: `GET /v1/jobs` (JWT, own non-deleted jobs), `GET /v1/jobs/{id}` (findings, metrics, artifact metadata), `DELETE /v1/jobs/{id}` (owner; deletes objects then soft-deletes), and `GET /v1/artifacts/{id}/{artifact}` (`clean`/`markdown`/`report`/`xray`; local stream or 302 to an R2 presigned URL). Non-owner, deleted, or expired jobs return `404`.
- SSE stream `GET /v1/jobs/{id}/stream`: relays Redis pub/sub payloads as `progress`/`finding`/`done` events with monotonic ids and 15-second `: ping` heartbeats; a terminal job on connect gets `done` and closes; deleted jobs close the stream.
- Python worker (`apps/worker/src/docsift_worker/`): Redis Stream consumer (`docsift:jobs`, group `docsift-workers`), per-attempt job claims (`jobs.worker_claim_id`), stale-entry reclaim, Postgres job/finding persistence, report storage, SSE event publishing, local/R2 storage parity, and a one-shot sandboxed subprocess runner. The pipeline currently validates MIME/magic then fails with `not_implemented`; real parsers, detectors, CDR, and AI integrations arrive in A4+.

Actual sanitization/CDR, AI audit integrations, multi-page X-Ray previews, and the Next.js UI are intentionally not built yet.

## Quickstart

```bash
cp .env.example .env   # optional for local dev; fill in secrets you have
docker compose up --build
```

Check the gateway:

```bash
curl http://localhost:8080/healthz
curl http://localhost:8080/readyz
```

PostgreSQL is exposed on `localhost:5440` and Redis on `localhost:6380`. Migrations in `db/migrations` (including `0004_worker_claim.sql` for `jobs.worker_claim_id`) are applied automatically on a fresh Postgres volume; re-apply with `make migrate`.

## Worker pipeline (current)

The worker consumes queue jobs and persists terminal state, but it does **not sanitize or trust documents yet**:

- Reads metadata-only JSON messages from Redis Stream `docsift:jobs` (group `docsift-workers`); `job_id` must be a UUID and unknown fields are rejected. Malformed or forged entries are acknowledged/dropped without a DB lookup.
- Claims a job with a per-attempt UUID in `jobs.worker_claim_id`. Stale pending stream entries are reclaimed with `XAUTOCLAIM` after `WORKER_CLAIM_IDLE_MS` (default `300000` ms) before reading new entries. Completion/failure requires the matching claim token, an unexpired non-deleted row (`expires_at > NOW()`), and `processing` status. The worker recreates the consumer group after Redis `NOGROUP`.
- Processes each file in a one-shot sandboxed subprocess (`docsift_worker.pipeline.runner`) with a fresh `0700` temp directory, `resource.setrlimit` caps, and a wall-clock timeout.
- The current `run_pipeline` only validates allowed MIME types and magic bytes, then raises `not_implemented`. Valid uploads therefore finish as `status: "failed"` with `error_code: "not_implemented"`, emitting failed `progress` and `done` events. No `clean`, `xray`, or `markdown` artifacts are produced yet, and there is no `ALLOW` verdict path.
- On completion (landing with A4+ pipeline code), writes the JSON report to `report/<job_id>/<claim_token>.json` before committing the job, findings, and metrics. When `delete_raw_immediately` is set, raw bytes are deleted only after the terminal DB commit, then `raw_object_key` is cleared. Skipped/lost-claim attempts delete their report key; stale reclaims and deleted jobs clean up the previous claim's report key.
- Publishes `progress`, `finding`, and `done` events on `docsift:job:<job_id>:events` per `contracts/sse-events.md`. Storage uses R2 only when all four `R2_*` vars are set; otherwise it uses the same local-disk fallback as the gateway.
- Worker config env vars include `DATABASE_URL`, `REDIS_URL`, `LOCAL_STORAGE_PATH`, `WORKER_CONSUMER_NAME`, `WORKER_CLAIM_IDLE_MS`, `WORKER_POLL_BLOCK_MS`, `WORKER_MAX_INPUT_BYTES`, and the `SANDBOX_*` limits.

## Implemented API

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /healthz` | Public | Liveness probe. |
| `GET /readyz` | Public | Readiness: PostgreSQL, Redis, and storage health plus active storage mode. |
| `GET /v1/auth/google/login` | Public, IP rate limited | Redirects to Google OAuth with `state` + PKCE S256. |
| `GET /v1/auth/google/callback` | Public | Verifies state/PKCE, verifies the Google ID token (`email_verified=true`), upserts the user, sets auth cookies, redirects to `${WEB_BASE_URL}/settings/api-keys?auth=success`. |
| `POST /v1/auth/refresh` | Refresh cookie | Rotates the refresh token and issues a new access JWT. |
| `POST /v1/auth/logout` | Refresh cookie | Revokes the refresh token and clears auth cookies; on revocation failure returns 500 and keeps cookies. |
| `GET /v1/auth/me` | JWT | Current user profile. |
| `POST /v1/api-keys` | JWT | Create a key. Body: `{"name":"ci","expires_in_days":90,"rate_limit_rpm":30}` (`expires_in_days` 1–365 default 90; `rate_limit_rpm` 1–600 default 30; default scopes `sanitize:write`, `jobs:read`). Plaintext `key` is returned once. |
| `GET /v1/api-keys` | JWT | List active keys (prefix, scopes, limits, `last_used_at`, expiry only). |
| `DELETE /v1/api-keys/{id}` | JWT | Revoke a user-owned key. |
| `POST /v1/demo/sanitize` | Public, IP rate limited | Upload (max 5 MB / 3 pages) or request a built-in `sample_id`; returns `202 {job_id, job_token}`. |
| `POST /v1/sanitize` | JWT or API key (`sanitize:write`) | Multipart PDF/image upload up to 25 MB / 500 PDF pages (images unrestricted by page count); stores raw bytes, inserts a job, enqueues metadata-only JSON, returns `202 {job_id}`. |
| `GET /v1/jobs` | JWT | List the caller's non-deleted jobs newest first (up to 200); object keys, findings, and metrics omitted. |
| `GET /v1/jobs/{id}` | JWT, API key (`jobs:read`), or demo token | Job detail with findings, metrics, and artifact metadata. Non-owner, deleted, or expired jobs return `404`. |
| `DELETE /v1/jobs/{id}` | JWT, API key (`jobs:read`), or demo token | Owner only. Deletes `raw`/`clean`/`xray`/`markdown`/`report` objects, then soft-deletes the job row and clears its keys; returns `204`. |
| `GET /v1/jobs/{id}/stream` | JWT, API key (`jobs:read`), or demo `?token=<job_token>` | SSE stream (`progress`, `finding`, `done`) relayed from Redis pub/sub; `retry: 3000`, monotonic `id:`, 15 s `: ping` heartbeat; no snapshot or replay. |
| `GET /v1/artifacts/{id}/{artifact}` | JWT, API key (`jobs:read`), or demo token | Owner only. `artifact` is `clean`, `markdown`, `report`, or `xray`; streams bytes locally or redirects `302` to an R2 presigned URL. X-Ray `page` accepts only `1` for now. |

Errors use `{"error":{"code":"...","message":"...","request_id":"..."}}`. All responses send `X-Request-Id`; JSON `/v1/` responses send `Cache-Control: no-store` (SSE sends `no-cache`).

### Authentication details

- Access JWT: `HS256`, 15 minutes, HttpOnly/Secure/SameSite=Lax cookie `ds_access` (or `Authorization: Bearer <jwt>` for non-browser clients).
- Refresh token: opaque 32-byte random value in HttpOnly cookie `ds_refresh` (path `/v1/auth`), stored as SHA-256 only, rotated atomically on refresh.
- OAuth state cookie: HMAC-SHA256 signed payload holding `state` + PKCE verifier, 10-minute TTL, path `/v1/auth/google`.
- API keys: `ds_live_<prefix8>_<43-char base62 secret>`. Only `key_prefix` and `SHA-256(full_key)` are stored. The API-key auth middleware (`Authorization: Bearer ds_live_...` or `X-API-Key`) applies each key's per-minute limit; `POST /v1/sanitize` requires the `sanitize:write` scope, and `GET /v1/jobs/{id}`, `DELETE /v1/jobs/{id}`, stream, and artifact routes require `jobs:read` (both are default scopes; missing scope returns `403 insufficient_scope`).
- Demo jobs: REST reads/deletes/artifacts send `X-Job-Token: <job_token>` (or `?token=`); SSE uses `?token=<job_token>` because EventSource cannot set headers. Only `SHA-256(job_token)` is stored and it expires with the job.
- Google OAuth requires `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the redirect URI registered as `${PUBLIC_BASE_URL}/v1/auth/google/callback`. Without credentials, login returns `503 oauth_not_configured`.

## Storage, TTL, and local fallback

- If all of `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, and `R2_BUCKET_NAME` are set, the gateway uses Cloudflare R2 (S3-compatible endpoint, path-style).
- If any is missing, it falls back to local disk at `LOCAL_STORAGE_PATH` (`/data/docsift-storage` in Compose), logs `storage.mode=local_fallback`, creates the directory with `0700`, writes files atomically with `0600`, and rejects path-traversal keys.
- `DEFAULT_TTL_HOURS` defaults to `24` and must be within `1–168`. The TTL sweeper runs every `TTL_SWEEP_INTERVAL` (default `15m`): it deletes `raw`/`clean`/`xray`/`markdown`/`report` objects for jobs past `expires_at` and any soft-deleted rows still holding object keys, and only then marks `deleted_at`. A failed object delete leaves the job for the next pass. Expired jobs also return `404` on read routes even before the sweep.
- Object keys are generated from random UUIDs (`security.NewObjectKey`), never user filenames.

## Development

```bash
make lint          # gofmt check + go vet (gateway)
make test          # go test (gateway) + pytest (worker, via uv)
make fmt           # gofmt -w
make dev           # docker compose up --build
make migrate       # re-apply all db/migrations/*.sql in order
```

Run the gateway locally without Docker:

```bash
cd apps/gateway
DATABASE_URL=postgres://docsift:docsift@localhost:5440/docsift?sslmode=disable \
REDIS_URL=redis://localhost:6380/0 \
LOCAL_STORAGE_PATH=$PWD/../../data/docsift-storage \
JWT_SECRET=$(openssl rand -hex 32) \
go run ./cmd/server
```

Run the worker tests:

```bash
cd apps/worker
uv run --extra dev pytest
uvx ruff check .
```

## Honest security limits (current)

- DocSift does not claim to be "100% immune" to prompt injection or document attacks. Detection is best-effort; outputs should still be treated as untrusted.
- Upload intake, queue consumption, job claiming/recovery, terminal persistence, and SSE event publishing exist, but no document sanitization, CDR, or AI audit pipeline exists yet (A4+). Valid uploads currently fail with `error_code: "not_implemented"`; nothing is returned as safe or sanitized.
- Worker claim recovery is at-least-once: a job idle longer than `WORKER_CLAIM_IDLE_MS` can be reclaimed and processed concurrently, though the claim token ensures only one attempt can commit. Files in the sandbox are untrusted and should not be relied on for production sanitization until the detector and CDR pipeline lands.
- The TTL sweeper runs inside the gateway process; if the gateway is not running, expired objects are not purged (configure an R2 lifecycle rule as a safety net).
- Rate limiting fails **open** when Redis is unreachable (logged as `ratelimit.backend_error`) so auth stays available; switch to fail-closed if abuse becomes a concern.
- Client IP rate limits use the direct TCP peer address; `X-Forwarded-For` / `X-Real-IP` are ignored. Behind a reverse proxy, all clients share the proxy's IP and rate limits until trusted-proxy support is added.
- HTTP read and write timeouts are 30 seconds, except `/stream` routes: the gateway skips the timeout middleware for them and the SSE handler clears its write deadline, relying on the 15 s heartbeat and client disconnect. SSE has no replay buffer or snapshot on connect; reconnect gets live events only, so clients should refetch `GET /v1/jobs/{id}` to re-sync state.
- X-Ray preview is single-page only for now (`?page=` values other than `1` return `404`); multi-page previews are deferred to the X-Ray pipeline phase.
- `JWT_SECRET` is required when `ENV=production`. In development an ephemeral random secret is generated if unset, so sessions do not survive restarts.
- Local-disk fallback is protected by filesystem permissions (`0700`/`0600`) but is not encrypted at rest.
- OAuth refresh-token reuse detection is not implemented: a revoked/rotated token is rejected, but it does not revoke the whole session family.
- Nebius Token Factory ZDR must be enabled in the Nebius organization profile when Phase 2 integrates it; it is not configurable from this repository.

## License

MIT — see `LICENSE`.
