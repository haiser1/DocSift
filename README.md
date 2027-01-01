# DocSift

**Multimodal Document Sanitizer Gateway for AI Agents & RAG** — drop-in Content Disarm & Reconstruction (CDR) plus a prompt-injection shield before untrusted documents reach a RAG pipeline or AI agent.

See `AGENTS.md` and `implementation_plan.md` for the binding architecture, security invariants, and full roadmap.

## Status: Phase 1 complete

Phase 1 delivers the foundation and auth layer:

- Monorepo scaffolding, `docker-compose.yml` (Go gateway, Python worker placeholder, PostgreSQL, Redis), SQL migrations.
- Go `chi` gateway with `healthz` / `readyz`.
- Google OAuth 2.0 (state + PKCE) + short-lived (15m) HS256 access JWT cookie, rotating SHA-256-hashed refresh tokens (7d).
- API key management (`ds_live_<prefix8>_<secret>`); only SHA-256 hashes are stored, plaintext is shown once.
- Redis fixed-window rate limiter (hashed IP keys for auth, per-key RPM for API key auth).
- Cloudflare R2 storage adapter with automatic local-disk fallback (+ structured warning) and a 15-minute TTL sweeper for expired jobs.
- Python worker scaffold (Redis connectivity only; sanitizer pipeline arrives in Phase 2).

Upload/sanitize endpoints, job persistence, SSE streaming, artifacts, and the Next.js UI are intentionally not built yet.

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

PostgreSQL is exposed on `localhost:5440` and Redis on `localhost:6380`. Migrations in `db/migrations` are applied automatically on a fresh Postgres volume; re-apply with `make migrate`.

## Phase 1 API

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /healthz` | Public | Liveness probe. |
| `GET /readyz` | Public | Readiness: PostgreSQL, Redis, and storage health plus active storage mode. |
| `GET /v1/auth/google/login` | Public, IP rate limited | Redirects to Google OAuth with `state` + PKCE S256. |
| `GET /v1/auth/google/callback` | Public | Verifies state/PKCE, verifies the Google ID token (`email_verified=true`), upserts the user, sets auth cookies, redirects to `${WEB_BASE_URL}/settings/api-keys?auth=success`. |
| `POST /v1/auth/refresh` | Refresh cookie | Rotates the refresh token and issues a new access JWT. |
| `POST /v1/auth/logout` | Refresh cookie | Revokes the refresh token and clears auth cookies. |
| `GET /v1/auth/me` | JWT | Current user profile. |
| `POST /v1/api-keys` | JWT | Create a key. Body: `{"name":"ci","expires_in_days":90,"rate_limit_rpm":30}` (`expires_in_days` 1–365 default 90; `rate_limit_rpm` 1–600 default 30). Plaintext `key` is returned once. |
| `GET /v1/api-keys` | JWT | List active keys (prefix, scopes, limits, `last_used_at`, expiry only). |
| `DELETE /v1/api-keys/{id}` | JWT | Revoke a user-owned key. |

Errors use `{"error":{"code":"...","message":"...","request_id":"..."}}`. All responses send `X-Request-Id`; all `/v1/` responses send `Cache-Control: no-store`.

### Authentication details

- Access JWT: `HS256`, 15 minutes, HttpOnly/Secure/SameSite=Lax cookie `ds_access` (or `Authorization: Bearer <jwt>` for non-browser clients).
- Refresh token: opaque 32-byte random value in HttpOnly cookie `ds_refresh` (path `/v1/auth`), stored as SHA-256 only, rotated atomically on refresh.
- OAuth state cookie: HMAC-SHA256 signed payload holding `state` + PKCE verifier, 10-minute TTL, path `/v1/auth/google`.
- API keys: `ds_live_<prefix8>_<43-char base62 secret>`. Only `key_prefix` and `SHA-256(full_key)` are stored. The API-key auth middleware (`Authorization: Bearer ds_live_...` or `X-API-Key`) applies each key's per-minute limit and is wired into upload routes in Phase 2.
- Google OAuth requires `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the redirect URI registered as `${PUBLIC_BASE_URL}/v1/auth/google/callback`. Without credentials, login returns `503 oauth_not_configured`.

## Storage, TTL, and local fallback

- If all of `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, and `R2_BUCKET_NAME` are set, the gateway uses Cloudflare R2 (S3-compatible endpoint, path-style).
- If any is missing, it falls back to local disk at `LOCAL_STORAGE_PATH` (`/data/docsift-storage` in Compose), logs `storage.mode=local_fallback`, creates the directory with `0700`, writes files atomically with `0600`, and rejects path-traversal keys.
- `DEFAULT_TTL_HOURS` defaults to `24` and must be within `1–168`. The TTL sweeper runs every `TTL_SWEEP_INTERVAL` (default `15m`): it deletes `raw`/`clean`/`report` objects for jobs past `expires_at` and only then marks `deleted_at`. A failed object delete leaves the job for the next pass.
- Object keys are generated from random UUIDs (`security.NewObjectKey`), never user filenames.

## Development

```bash
make lint          # gofmt check + go vet (gateway)
make test          # go test (gateway) + pytest (worker, via uv)
make fmt           # gofmt -w
make dev           # docker compose up --build
make migrate       # re-apply db/migrations/0001_init.sql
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
```

## Honest security limits (current)

- DocSift does not claim to be "100% immune" to prompt injection or document attacks. Detection is best-effort; outputs should still be treated as untrusted.
- No document sanitization, CDR, or AI audit pipeline exists yet (Phase 2+). The worker only checks Redis connectivity.
- The TTL sweeper runs inside the gateway process; if the gateway is not running, expired objects are not purged (configure an R2 lifecycle rule as a safety net).
- Rate limiting fails **open** when Redis is unreachable (logged as `ratelimit.backend_error`) so auth stays available; switch to fail-closed if abuse becomes a concern.
- `chi` `RealIP` trusts `X-Forwarded-For` / `X-Real-IP` headers. Deploy behind a trusted reverse proxy that overwrites these headers, otherwise client-IP rate limiting can be spoofed.
- `JWT_SECRET` is required when `ENV=production`. In development an ephemeral random secret is generated if unset, so sessions do not survive restarts.
- Local-disk fallback is protected by filesystem permissions (`0700`/`0600`) but is not encrypted at rest.
- OAuth refresh-token reuse detection is not implemented: a revoked/rotated token is rejected, but it does not revoke the whole session family.
- Nebius Token Factory ZDR must be enabled in the Nebius organization profile when Phase 2 integrates it; it is not configurable from this repository.

## License

MIT — see `LICENSE`.
