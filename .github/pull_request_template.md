## Summary

<!-- What changed and why. Link the issue/task if any. -->

## Domain (1 PR = 1 domain)

- [ ] `apps/gateway/` (BE)
- [ ] `apps/worker/` (BE)
- [ ] `apps/web/` (FE)
- [ ] `db/migrations/`, `docker-compose.yml`, `Makefile` (BE)
- [ ] `contracts/`, docs, governance (both owners)

## Contract check

- [ ] No API/SSE field, status code, or enum changed
- [ ] Contract changed: `contracts/openapi.yaml` (+ `sse-events.md` if events) updated and `contracts/mocks/` matches
- [ ] No undocumented fields, routes, status codes, or enum values invented

## Verification (commands run)

- [ ] `make lint && make test`
- [ ] `cd apps/gateway && go vet ./... && go test ./...` (if gateway touched)
- [ ] `cd apps/worker && uvx ruff check . && uv run --extra dev pytest -q` (if worker touched)
- [ ] `cd apps/web && pnpm lint && pnpm typecheck && pnpm build` (if web touched)
- [ ] `npx --yes @redocly/cli lint contracts/openapi.yaml` (if contracts touched)

## Security check

- [ ] No `.env`, secrets, API keys, tokens, or real user documents committed
- [ ] No AGPL dependency added (no `PyMuPDF`/`fitz`)
- [ ] No raw file bytes in Redis; magic-bytes/body-size/path-traversal/ownership checks intact
- [ ] Server keys (`NEBIUS_API_KEY`, `TAVILY_API_KEY`, `COMPOSIO_API_KEY`, JWT/R2) not exposed to client code

## UI (required if touching `apps/web/`)

- [ ] Screenshots attached (light + dark) for changed screens
- [ ] Follows `DESIGN.md`: no color-only severity, neutral document stage framing, accessible labels
