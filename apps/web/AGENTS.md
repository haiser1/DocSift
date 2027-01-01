# apps/web/AGENTS.md

Next.js UI rules. Read root `/AGENTS.md` first; root rules win on conflict. `apps/web/` is not scaffolded yet (Phase 3); these rules apply from the first commit.

## Stack and conventions

- Next.js 16 App Router, TypeScript strict, Tailwind CSS, Zod for every form/API/SSE payload, `pnpm`.
- Pages in `app/`, shared UI in `components/`, API client/types/schemas in `lib/api/`. Server components by default; client components only for interactivity, SSE, and browser APIs.
- Use App Router conventions (`page.tsx`, `layout.tsx`, async route params). No new state/data library without need; React state/context + `fetch`/`EventSource`.
- `package.json` scripts must provide `lint`, `typecheck`, and `build` so CI can run `pnpm lint && pnpm typecheck && pnpm build`.

## DESIGN.md is binding

- Follow `DESIGN.md`: Linear base for shell/nav/forms, GitLab Pajamas for `PipelineStepper` live stages (L1–L6), Elastic UI/Blueprint forensic findings table and X-Ray inspector.
- Never encode severity/verdict with color alone: every badge pairs color + explicit text label (`ALLOW`, `SANITIZED`, `BLOCK`; `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) + distinct icon/shape.
- Use design tokens (`--bg-canvas`, `--bg-surface`, `--bg-elevated`, `--bg-document-stage`, `--border-*`, `--text-*`, `--accent-*`) in both light and dark mode. Reserve red/amber/green for security states; selected rows use `--accent-subtle` + indigo left bar, not severity color.
- Frame white PDF / X-Ray PNG canvases inside the neutral `--bg-document-stage` mat in both themes. Prefer flat hairline rows/tables over nested cards. Sans for UI, mono (`tabular-nums`) for IDs, key prefixes, nonce tags, coordinates, excerpts, metrics.
- Accessibility: WCAG AA contrast, `aria-label` on icon-only controls, visible focus ring, keyboard-operable dropzone/modals. Show 24h TTL + ZDR note and the honesty disclaimer from `DESIGN.md`.
- Required states: 1-click samples (`Clean Invoice`, `White-Text Resume`, `Fake System Banner`, `OCR Poisoning Scan`), pipeline stages queued/running/passed/flagged/skipped, scan page queued/processing/completed/failed/expired/deleted, alerts connected/pending/expired, benchmark empty state.

## Contract and data

- Never invent undocumented fields, statuses, or enum values. Use shared types from `contracts/openapi.yaml` + `contracts/mocks/` and `contracts/sse-events.md`. Required enums: `profile` `strict|balanced|audit`; `status` `queued|processing|completed|failed`; `verdict` `ALLOW|SANITIZED|BLOCK`; `severity` `low|medium|high|critical`.
- One typed API client with mock/live transports (`NEXT_PUBLIC_USE_MOCKS=1` default in dev, `0` live). Every screen works against `contracts/mocks/` before live wiring. On contract changes, update contract + mocks first, then Zod/types/client.
- SSE: subscribe to `GET /v1/jobs/{id}/stream` with `EventSource`; demo jobs pass `?token=<job_token>` (EventSource cannot set headers), authenticated jobs rely on HttpOnly cookies. REST calls send `X-Job-Token` for demo jobs. Close `EventSource` on unmount and on terminal `done`; handle reconnect/error states and ignore unknown event names.
- Auth: login redirects to `/v1/auth/google/login`; session from `/v1/auth/me`; logout `POST /v1/auth/logout`; handle `?auth=success` and `?auth=error&reason=`. Never persist API key plaintext beyond the one-time reveal modal; never log tokens.
- Artifacts: download via `/v1/artifacts/{id}/{clean|xray|markdown|report}`; render Safe Markdown as escaped monospace text with the visible nonce delimiter (no `dangerouslySetInnerHTML` on untrusted content).

## Security

- Never expose server secrets (`NEBIUS_API_KEY`, `TAVILY_API_KEY`, `COMPOSIO_API_KEY`, JWT/R2 secrets) in client code, `NEXT_PUBLIC_*`, logs, or bundles. Only `NEXT_PUBLIC_API_BASE_URL` and `NEXT_PUBLIC_USE_MOCKS` belong in public env.
- Never pass raw uploads or artifact images through the Next.js Image Optimizer (`<Image>`); use `<img>` or `unoptimized` so untrusted bytes are never optimized/server-proxied.
- Validate files/forms client-side with Zod; demo limits are hints only, the server is authoritative. Do not buffer untrusted uploads through server actions without explicit limits.

## Commands (once `apps/web/package.json` exists)

- `cd apps/web && pnpm install --frozen-lockfile`
- `cd apps/web && pnpm lint && pnpm typecheck && pnpm build`
- CI skips the web job until `apps/web/package.json` exists.
- Check keyboard navigation and responsive layout for changed screens; attach light and dark screenshots to the PR.
