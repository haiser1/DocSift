# apps/gateway/AGENTS.md

Go gateway rules. Read root `/AGENTS.md` first; root rules win on conflict.

## Stack and layout

- Go 1.27, `chi/v5`, `pgx/v5/pgxpool`, `go-redis/v9`, AWS SDK v2 (R2), `golang-jwt/jwt/v5`, `golang.org/x/oauth2` + Google `idtoken`.
- Entrypoint `cmd/server/main.go`; router/middleware `internal/http`; handlers `internal/http/handlers`; shared JSON `internal/http/httpx`; repos `internal/repo`; storage `internal/storage`; crypto/keys `internal/security`; rate limiter `internal/ratelimit`; config `internal/config`.
- Keep handlers thin, SQL in `internal/repo`, secrets/crypto in `internal/security`. No new web framework; use `chi`.

## HTTP conventions

- Router: `chi.NewRouter()` with the middleware order in `internal/http/router.go`: `RequestID`, `ResponseRequestID`, `Logger`, `Recoverer`, 30s `Timeout`, `SecurityHeaders`, strict `CORS` (allowed headers include `Authorization`, `X-API-Key`, `X-Job-Token`, `X-Request-Id`). Do not enable `chimw.RealIP`: client-IP rate limits use the direct TCP peer address (forwarded headers are untrusted; behind a reverse proxy limits aggregate per proxy IP until trusted-proxy support exists). HTTP server timeouts are 30s read/write; future SSE handlers must extend their write deadline (e.g. `http.ResponseController`).
- JSON responses use `httpx.WriteJSON`; errors use `httpx.WriteError` -> `{"error":{"code","message","request_id"}}`. Never leak stack traces, raw SQL, or wrapped errors; log with `slog` and return generic `internal_error`.
- Every response sends `X-Request-Id`; `/v1/*` sends `Cache-Control: no-store`. Keep cookie names/paths: `ds_access` (`/`), `ds_refresh` (`/v1/auth`), `ds_oauth_state` (`/v1/auth/google`).
- Auth middleware: `RequireJWT` accepts `ds_access` cookie or non-API-key `Bearer`; `APIKeyAuth` accepts `X-API-Key` or `Bearer ds_live_...`, applies per-key RPM, populates user + API key context. `RequireScope` enforces API-key scopes on routes needing them (`POST /v1/sanitize` requires `sanitize:write`; missing scope returns `403 insufficient_scope`; JWT sessions pass). Rate-limit Redis keys hash client IPs (never raw IP); limiter fails open on Redis errors (log `ratelimit.backend_error`).
- Add handler/middleware tests in the same PR (status, JSON shape, error code, headers, ownership).

## Database

- `pgxpool` with parameterized `$1` SQL only; never interpolate values or identifiers. Cast UUID params (`$1::uuid`); map `pgx.ErrNoRows` to `repo.ErrNotFound`.
- Return 404 `not_found` for missing or non-owned resources (no existence leak). Revocations filter by `user_id` + `id`.
- Multi-row state changes (e.g. refresh rotation) run in a transaction. Migrations are idempotent `db/migrations/NNNN_*.sql` applied via `make migrate`; never edit applied migrations.

## Upload, storage, TTL

- Validate uploads before storage/queue: magic bytes (PDF `%PDF-`, PNG/JPEG/WebP signatures), not extensions; `http.MaxBytesReader`; reject obvious PDF bombs/page limits. PDF page counts come from `pdfcpu` parsing (with a 5s timeout and raw `/Count > 10000` precheck), not regex. Demo: max 5 MB / 3 pages, per-IP Redis rate limit; `/v1/sanitize`: JWT or API key with `sanitize:write`, max 25 MB / 500 PDF pages. Built-in demo samples are embedded under `internal/http/handlers/samples/` and seeded to storage at startup; if queue enqueue fails, best-effort delete the job row. Redis stream is trimmed approximately to its latest 10,000 entries.
- `internal/storage` interface is the only file access: R2 when all `R2_*` set, else local disk fallback (`0700` dir, atomic `0600` files, path-traversal guard). Never build keys from user filenames; use `security.NewObjectKey` (UUID). No raw file bytes in Redis; queue metadata JSON only (`job_id`, `storage_key`, `profile`, `mime_type`, `scan_urls`, `delete_raw_immediately`).
- Default TTL 24h, `ttl_hours` 1–168 (`internal/config` constants). Sweeper runs every `TTL_SWEEP_INTERVAL` (15m default), deletes stored raw/clean/xray/markdown/report objects for expired jobs, then sets `deleted_at`; failures leave the job for the next pass. Manual delete must do the same immediately.
- Job ownership: JWT owner, API key owner, or demo `X-Job-Token` (REST) / `?token=` (SSE). Store only `SHA-256(job_token)`. SSE proxies Redis pub/sub `docsift:job:<job_id>:events` per `contracts/sse-events.md`; disable buffering, send heartbeats, close on terminal `done`.
- Artifacts: `GET /v1/artifacts/{id}/{clean|xray|markdown|report}` checks ownership; stream locally or presign/redirect for R2; non-owner gets 404.

## Auth, API keys, Composio

- Google OAuth: `state` + PKCE S256, HMAC-signed state cookie (10m), verify `email_verified=true`; set 15m HS256 access JWT and rotating 7d opaque refresh token (only SHA-256 hash stored, rotated atomically). Logout returns 500 and leaves cookies intact when refresh-token revocation fails. API keys: `ds_live_<prefix8>_<secret43>`, prefix + SHA-256 hash stored, plaintext returned once; default scopes `sanitize:write`, `jobs:read`.
- Composio: toolkit enum `slackbot|slack|discord|jira|gmail`; connect creates a pending state hash tied to the authenticated `user_id`; callback verifies state + user before saving `connected_account_id` (never trust query params alone); verify webhook signatures and handle `composio.connected_account.expired` -> `expired`. Alert payloads carry sanitized metadata only.

## Commands

- From repo root: `make gateway-lint`, `make gateway-test`.
- In `apps/gateway`: `test -z "$(gofmt -l .)"`, `go vet ./...`, `go test ./...`, `go build ./...`.
