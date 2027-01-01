# AGENTS.md

Binding operating contract for AI agents and humans in **DocSift**. Read this file first, then **read the nested `AGENTS.md` in the service folder you are editing** before changing files there.

## Repo map

- `apps/gateway/` — Go (`chi`) HTTP gateway: OAuth/JWT, API keys, rate limits, R2/local storage, TTL sweeper. See `apps/gateway/AGENTS.md`.
- `apps/worker/` — Python 3.12 isolated sanitizer worker; Phase 1 placeholder, pipeline planned. See `apps/worker/AGENTS.md`.
- `apps/web/` — Next.js 16 UI (TypeScript, Tailwind); not scaffolded yet. See `apps/web/AGENTS.md`.
- `db/migrations/` — idempotent PostgreSQL migrations (`0001_init.sql`, `0002_phase2.sql`).
- `contracts/` — shared API contract: [`openapi.yaml`](contracts/openapi.yaml), [`sse-events.md`](contracts/sse-events.md), [`mocks/`](contracts/mocks/), [`README.md`](contracts/README.md).
- `docker-compose.yml`, `Makefile` — local stack and task entrypoints.
- [`DESIGN.md`](DESIGN.md) — binding UI design system; [`implementation_plan.md`](implementation_plan.md) — architecture and roadmap; [`TASKS.md`](TASKS.md) — task split; [`README.md`](README.md) — honest status and limits.

## Commands (repo root unless noted)

- Setup: `cp .env.example .env`, then `docker compose up --build` (or `make dev`). Apply migrations with `make migrate`.
- Gateway (Go 1.27): `make gateway-lint` (`gofmt -l` check + `go vet ./...`), `make gateway-test` (`go test ./...`), `cd apps/gateway && go build ./...`.
- Worker (Python 3.12, `uv`): `make worker-test` (`cd apps/worker && uv run --extra dev pytest -q`), `cd apps/worker && uvx ruff check .`.
- Web (once `apps/web/package.json` exists, `pnpm`): `cd apps/web && pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm build`.
- Contracts: `npx --yes @redocly/cli lint contracts/openapi.yaml`.
- Before opening any PR run `make lint && make test` plus the affected domain commands above.

## Git and PR workflow

- GitHub Flow: short-lived branch -> Pull Request -> **Squash and Merge** to `main`. Never push directly to `main`. No long-lived `dev` branch.
- Branch prefixes: `be/`, `worker/`, `fe/`, `contracts/`, `docs/`, `chore/`.
- Conventional Commits scoped to the domain: `feat(gateway): ...`, `fix(worker): ...`, `feat(web): ...`, `chore(contracts): ...`, `docs: ...`, `ci: ...`.
- **1 PR = 1 domain** (exception: a small contract-sync PR updating `contracts/` + mocks/types together). Do not mix gateway and web changes.
- Before opening a PR: run the checks for every touched path, review `git diff`, confirm nothing secret or generated is staged, and fill `.github/pull_request_template.md`.

## Ownership and edit boundaries

| Path | Owner | Agent may edit freely | Requires approval | Never edit without owner |
| :--- | :--- | :--- | :--- | :--- |
| `apps/gateway/`, `apps/worker/`, `db/migrations/`, `docker-compose.yml`, `Makefile` | `@haiser1` (BE) | BE agent, inside owned paths | BE owner review | FE agent must never edit |
| `apps/web/`, `DESIGN.md` | `@maulanaadib` (FE) | FE agent, inside owned paths | FE owner review | BE agent must never edit |
| `contracts/`, root `AGENTS.md`, `CLAUDE.md`, `README.md`, `implementation_plan.md` | both | only in a focused contract/docs PR | **human approval from both owners** | no unilateral agent rewrite |
| `.github/` | `@haiser1` (BE) | BE agent with human approval | **human approval required** | FE agent must never edit |

- Root `AGENT.md` is a 1-line pointer to this file; do not duplicate rules there.
- Security/invariant changes (auth, ownership checks, storage, sandbox, secrets) require explicit human review even inside an owned folder.

## Contract-first rule

- Never invent undocumented JSON fields, routes, status codes, or enum values. Required enums: `profile` = `strict|balanced|audit`; `status` = `queued|processing|completed|failed`; `verdict` = `ALLOW|SANITIZED|BLOCK`; `severity` = `low|medium|high|critical`.
- If a field is missing or needs renaming: update `contracts/openapi.yaml` (+ `contracts/sse-events.md` for events) and `contracts/mocks/` **first in a small contracts PR** before changing service code. FE types/Zod and BE handlers/worker then follow against the merged contract.
- Frozen transport: `POST /v1/demo/sanitize` returns `job_id` + `job_token`; REST reads send `X-Job-Token`, SSE uses `?token=`; only `SHA-256(job_token)` is stored. Worker queue is Redis Stream `docsift:jobs` (group `docsift-workers`) with metadata JSON only; progress events use Redis pub/sub `docsift:job:<job_id>:events`. See `contracts/README.md`.

## Security and non-negotiables

- Never commit `.env`, secrets, API keys, tokens, or real user documents; `.env.example` only.
- Never expose `NEBIUS_API_KEY`, `TAVILY_API_KEY`, `COMPOSIO_API_KEY`, JWT secrets, or R2 credentials to client code or logs.
- Never add AGPL dependencies. **No `PyMuPDF`/`fitz`**; use `pikepdf` (MPL-2.0), `pypdfium2`, `Pillow`.
- Never store raw PDF/file bytes in Redis; queue metadata JSON only.
- Never bypass Go magic-bytes validation, `http.MaxBytesReader` body caps, path-traversal guards, or ownership checks on `{id}` routes (non-owner returns 404, no existence leak).
- Never route Nebius Token Factory through third-party proxies; call `https://api.tokenfactory.nebius.com/v1/` directly. Models: `nvidia/Nemotron-3_5-Lightning`, `nvidia/Nemotron-3.5-Super-VL`.
- Preserve storage fallback: all `R2_*` set -> R2; any missing -> local disk (`0700` dir, `0600` files) with structured warning. Default TTL 24h, request range 1–168h; object keys from random UUIDs, never user filenames.
- Never pass raw untrusted uploads/artifacts through the Next.js Image Optimizer. Never render untrusted content unescaped. Sanitized Markdown wraps in a random per-request `<UNTRUSTED_DOCUMENT nonce="...">` delimiter with XML escaping.
- Auth: enforce OAuth `state` + PKCE and `email_verified=true`; 15m HttpOnly access JWT; rotating 7d refresh token; API keys `ds_live_<prefix8>_<secret43>`. Store only SHA-256 hashes; show plaintext API key once.
- Composio: verify pending state tied to the authenticated user before saving `connected_account_id`; verify webhook signatures; `composio.connected_account.expired` marks expired. Alert payloads contain sanitized metadata only — never document text, PII, or raw injection payloads.
- Honest claims only: no "100% immune" wording; document limitations.

## Before editing any service folder

1. Read that folder's nested `AGENTS.md` (`apps/gateway/AGENTS.md`, `apps/worker/AGENTS.md`, `apps/web/AGENTS.md`).
2. Check `contracts/` if the change touches an API field, enum, SSE event, or artifact.
3. Keep changes scoped to the requested domain and run its verification commands.
