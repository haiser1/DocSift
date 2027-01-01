# DocSift — Team Task Plan (2 people, async-first)

Source of truth: `implementation_plan.md` and `AGENTS.md`. This file splits the remaining work into independently deliverable tasks so both people can work in parallel without waiting on each other.

## Team split (swap tracks if skill sets differ)

- **A — Backend / Worker (critical path):** `apps/gateway`, `apps/worker`, `db/`, `docker-compose.yml` (backend services), Makefile backend targets.
- **B — Web / UI + Evaluation:** `apps/web`, `contracts/`, `benchmarks/`, final README and demo video.

**Starting state note:** Phase 1 foundation plus upload intake exist (OAuth/JWT, API keys, rate limiter, R2/local storage + TTL sweeper, `/healthz`, `/readyz`, `POST /v1/sanitize`, `POST /v1/demo/sanitize`, embedded demo samples, migrations `0001`–`0003` including `xray_object_key`/`demo_token_hash`/`user_integrations`/`markdown_object_key`). The jobs/SSE/artifacts/integrations routes, worker pipeline, `apps/web`, and benchmark harness do **not** exist yet. A2 and the remaining worker/UI tasks cover the gap; B0–B7 cover the UI against mocks.

## Async working rules

1. **Contract first, mocks first (B0).** The UI never waits on the backend. A single typed API client switches transports via `NEXT_PUBLIC_USE_MOCKS=1` (default in dev) vs `0`. Every screen must be fully usable with fixtures before live wiring in B8.
2. **Freeze data shapes early.** `contracts/fixtures/*.json` is the shared contract (jobs, findings, report, SSE transcript, demo `job_token`, API keys, auth, integrations, benchmark). A reviews B0; any later change edits fixture + Zod types + server code in the same PR and is called out in the PR title.
3. **Owned directories, no merge conflicts.** A stays in backend paths; B stays in `apps/web`, `contracts/`, `benchmarks/`. B adds the `web` service block to `docker-compose.yml` in B1 and web targets to `Makefile`; A avoids those edits. README is owned by B10; A writes audit notes to `docs/security-audit.md`.
4. **One task = one PR.** Prefix PR titles with the task ID (`A4: ...`, `B3: ...`). Post a one-line status note on the task when blocked or when an endpoint becomes live. No scheduled meetings needed; only short contract reviews (B0 sign-off, B7 snippets, B8 handoff).
5. **Freeze in A0 (M0):** queue and persistence contract. Recommended: Redis queue carries job metadata only; worker writes final job/findings/metrics to Postgres via `DATABASE_URL`; progress events go over Redis pub/sub `docsift:job:<id>:events`. Document this in `contracts/README.md`.
6. **Demo auth transport (freeze in B0/A0):** `POST /v1/demo/sanitize` returns `{job_id, job_token}`; REST reads send `X-Job-Token`, SSE uses `?token=` (EventSource cannot set headers). Logged-in UI uses the HttpOnly JWT cookie. Job token grants access to that job only and expires with the job.
7. **Global definition of done:** touched checks pass (`go vet ./... && go test ./...`; `pytest`; `npm run lint && npm run build`), no AGPL/PyMuPDF, no secrets committed, no raw file bytes in Redis, R2 and local fallback both still work.

## Capacity check

Rough totals: A ≈ 37 dev-days (+0.5d A4, +0.5d A7), B ≈ 24.5 dev-days (+0.5d B9) across ~41 working days (Jan 15–Mar 11, 2027). A is the critical path and slightly over capacity in M1/M2; B has ~15 days of slack and should absorb `A9` (Tavily) and other self-contained Python tasks (`A12`, `A14`) once UI mocks are done; `apps/worker/corpus/paired/` generation can be handed to B if A is tight. **Cut order if slipping:** A14 → A13 → A12 → A11; never cut the demo-critical path (A0–A4, A6–A8, A10, B0–B5, B7–B8).

---

## Milestone 0 — Contract, mocks, and migration (Jan 15–16)

### B0 — Shared contract fixtures + mock API transport
- **Owner:** B · **Est:** 1d · **Depends:** none · **A reviews**
- Create `contracts/fixtures/`: job states (`processing`, completed `ALLOW`/`SANITIZED`/`BLOCK`, `failed`), findings, audit report, SSE event script for layers L1–L6 (`progress`, `finding`, `done`), sample catalog, demo upload response `{job_id, job_token}`, API keys, `/v1/auth/me`, integrations (pending/active/expired), benchmark summary. Include mock X-Ray / human-view / clean PNGs and a nonce-tagged markdown sample under `apps/web/public/mocks/`.
- Build `apps/web/lib/api/`: Zod schemas + TS types + one client interface with mock and live transports. Mock SSE replays a timed fixture script through the same reducer used for live `EventSource`.
- Write `contracts/README.md`: fixture change protocol, demo auth transport, worker queue/persistence contract (from A0), sample IDs.
- Contract sync note (A4/A7/B9): `contracts/fixtures/benchmark.json` and Zod types should include `pairwise_accuracy`, `paired_ranking_accuracy`, `pair_count`, `tie_count`, and `per_family_breakdown`; findings should carry the standardized signal codes (`invisible_render`, `transparent`, `tiny_font`, `low_contrast`, `offpage`, `diff_invisible`).
- **Done:** mock transport unit-tested; A has reviewed and approved fixture shapes; no screen needs a running backend.

### A0 — M0 infra, migration, and contract sign-off
- **Owner:** A · **Est:** 0.5d · **Depends:** none · **Reviews B0**
- Review B0 fixtures and confirm queue/persistence/channel names in `contracts/README.md`.
- Add idempotent `db/migrations/0002_phase2.sql`: `user_integrations` table (per plan schema), `jobs.xray_object_key`, demo job token hash column (or chosen equivalent). Update `make migrate` to apply all `db/migrations/*.sql` in order.
- Update `docker-compose.yml`, `.env.example`, and gateway CORS: worker gets `DATABASE_URL` + all integration env vars; CORS allows `PATCH` and `X-Job-Token`; document new vars.
- **Done:** migrations apply cleanly on a fresh Postgres; `.env.example` complete; B0 fixtures approved.

---

## Milestone 1 — Core pipeline + mocked UI (Jan 19–Feb 4)

### A1 — Gateway: upload intake (`/v1/sanitize`, `/v1/demo/sanitize`)
- **Owner:** A · **Est:** 2.5d · **Depends:** A0 · **Target:** Jan 21
- `POST /v1/sanitize` (JWT or API key): multipart `file`, `profile`, `ttl_hours`, `scan_urls`, `delete_raw_immediately`; magic bytes + PDF header/bomb checks; `http.MaxBytesReader`; `ttl_hours` clamped 1–168 (default 24); store raw object under UUID key; insert job; enqueue metadata-only JSON; return 202 `{job_id}`.
- `POST /v1/demo/sanitize` (public, Redis IP rate limit): max 5 MB / 3 pages; `sample_id` from shared catalog with cached result path; issue `job_token` (store hash only); return 202 `{job_id, job_token}` and rate-limit headers.
- Tests: fake extension rejected, oversize rejected, TTL clamping, Redis payload snapshot contains no file bytes, demo limit/sample path, response matches B0 fixture.
- **Done:** new handler tests pass; gateway lint/vet/test green.

### A2 — Gateway: jobs, SSE proxy, artifacts, delete
- **Owner:** A · **Est:** 2.5d · **Depends:** A0 · **Target:** Jan 23
- `GET /v1/jobs` (JWT, own jobs); `GET /v1/jobs/{id}` (owner JWT / API key / demo token); `GET /v1/jobs/{id}/stream` SSE proxy (owner via cookie, header, or `?token=`; subscribe to pub/sub, heartbeat, close on terminal state, disable buffering); `GET /v1/artifacts/{id}/{clean|xray|markdown|report}` (ownership check; local stream or R2 presign); `DELETE /v1/jobs/{id}` (delete raw/clean/xray/markdown/report objects + soft-delete).
- Return 404 for non-owner (no existence leak). TTL sweeper already deletes `raw`/`clean`/`xray`/`markdown`/`report` keys; reuse that cleanup for manual delete.
- Tests: cross-user and cross-key ownership, demo token scope, artifact 404, SSE proxy with fake Redis, sweeper includes xray/markdown.
- **Done:** `go test ./...` passes with ownership matrix covered.

### A3 — Worker: sandbox, plugin layout, queue consumer, DB writes
- **Owner:** A · **Est:** 2d · **Depends:** A0 · **Target:** Jan 21
- Refactor worker to `apps/worker/src/docsift_worker/` per plan (`main.py`, `config.py`, `storage.py`, `sandbox.py`, `schemas.py`, `parsers/`, `detectors/`, `pipeline/`); update `pyproject.toml` and Dockerfile.
- `sandbox.py`: one-shot subprocess per file with `0700` temp dir, `resource.setrlimit`, wall-clock timeout, guaranteed cleanup in `finally`; `storage.py` R2/local parity with gateway.
- Redis metadata-only consumer with safe claim/ack and failure path (`failed` + `error_code`); progress publish on `docsift:job:<id>:events`; final job + findings + metrics persist to Postgres per A0 contract.
- Tests: tempdir cleanup on success/timeout/crash, rlimit enforcement, queue message has no bytes, local storage adapter round-trip (R2 mocked).
- **Done:** `pytest` passes; Dockerfile still builds; worker processes a synthetic job end-to-end.

### A4 — Worker: PDF/image parsers + L1 differential visibility + OCR guard
- **Owner:** A · **Est:** 4.5d · **Depends:** A3 interfaces · **Target:** Jan 27
- `parsers/pdf.py` (pikepdf + pypdfium2, no PyMuPDF), `parsers/image.py` (Pillow; PNG `tEXt`/`zTXt`/`iTXt`, SVG metadata/comments/scripts), page/size safety caps and demo 3-page limit.
- Standardized 6-field PDF geometry signals extracted once per text span via `pikepdf.parse_content_stream()` + `pypdfium2` (track `q`/`Q`, `cm`, `gs` → `/Resources/ExtGState` `ca`/`CA`, color operators, `Tf`, `Tr`, and Form XObject `Do` with recursion/cycle guards):
  - Core 6 fields: `render_mode`, `font_size` (effective pt), `fill_color`, `fill_opacity` (`ca`/`CA`, default `1.0`), `bbox` (PDF user space + effective `MediaBox`/`CropBox`), `text`.
  - Standardized signal codes: `invisible_render` (`3 Tr`), `transparent` (`ca < 0.05` or stroke-only equivalent), `tiny_font` (`<= 1.0pt` strong; `> 1.0pt && <= 4.0pt` `LOW` candidate pending `diff_invisible`), `low_contrast`, `offpage`, `diff_invisible`.
- `detectors/diff_visibility.py`: consumes A4's span schema directly (no duplicate stream parsing); render Image A, strip only target `Tj`/`TJ` operators via `pikepdf` content stream (handle multi-operator `BT`/`ET`), render Image B, compute pixel delta in box; near-zero delta → proven invisible (`diff_invisible`); raster-background cases emit escalation flag for VLM.
- `detectors/ocr_guard.py`: detect `3 Tr`; record `is_ocr_candidate` and `matched_image_bbox` for `3 Tr` over full-page scans; classify as LOW `benign_ocr_candidate` + VLM OCR cross-check escalation; never blind-block `3 Tr`.
- Corpus fixtures/scripts under `apps/worker/corpus/`: white-on-white hidden text, white text on dark banner, covered dark text, `ca=0.0` transparent text, benign semi-transparent watermark (`ca=0.25`), off-page text, benign `3 Tr` scan, `3 Tr` OCR-poisoned scan, clean invoice/paper; tests assert findings/severities.
- **Done:** pytest proves hidden text detected on synthetic fixtures, benign controls (dark-banner white text, `ca=0.25` watermark, benign `3 Tr` scan) emit no HIGH finding, and clean control produces no HIGH finding.

### A5 — Worker: L2 Unicode guard + metadata guard
- **Owner:** A · **Est:** 2d · **Depends:** A3, A4 span schema · **Target:** Jan 29
- `detectors/unicode_guard.py`: Unicode Tags (`U+E0000–U+E007F`), GlassWorm variation selectors (`U+FE00–U+FE0F`), abnormal ZWJ chains, PUA runs, Bidi (`U+202A–U+202E`, `U+2066–U+2069`), NFKC, bounded Base64/Hex decoding with hard caps.
- `detectors/metadata_guard.py`: consumes A4's 6-field geometry spans (no duplicate PDF content-stream parser); tiered micro-font thresholds — `<= 1.0pt` = strong `tiny_font`, `> 1.0pt && <= 4.0pt` = `LOW` only (requires `diff_invisible` confirmation so footnotes/scientific chart labels are not flagged `HIGH`); off-page text against MediaBox/CropBox, suspicious PDF Info/XMP fields; audit and strip PNG/JPEG/WebP/SVG metadata before any VLM call.
- Tests for each trigger, benign controls (`2.5–3.5pt` footnote, benign emoji ZWJ sequences), strip verification, decoder-bomb cap.
- **Done:** pytest passes; findings match schema.

### A6 — Worker: orchestrator, verdict matrix, CDR rebuild, Safe Markdown
- **Owner:** A · **Est:** 3d · **Depends:** A4, A5 · **Target:** Feb 1
- Tiered orchestrator (deterministic L1–L3 before L4), profile matrix from plan §6.5 (`audit`/`balanced`/`strict`), evidence-based severity → verdict, risk score, layer timings/token/cost metrics.
- `pipeline/cdr_rebuild.py`: structural clean and high-risk rasterize-and-rebuild outputs; `delete_raw_immediately` support; safe Markdown wrapped in random per-request `<UNTRUSTED_DOCUMENT nonce="...">` with XML escaping.
  - Legitimate `3 Tr` OCR layer preservation: in structural clean mode, preserve verified `3 Tr` OCR layers intact (do not blindly strip as invisible text, do not force re-OCR). Strip or quarantine `3 Tr` spans only on confirmed VLM `ocr_poisoning` mismatch or `strict`-mode rasterize-and-rebuild triggered by `HIGH`/`CRITICAL` findings.
  - VLM-skipped fallback: when `NEBIUS_API_KEY` is unset or VLM times out, keep `benign_ocr_candidate` as `ALLOW` (never escalate to `BLOCK`) with warning note `"OCR layer unverified (VLM skipped)"`.
  - Safe Markdown provenance: tag blocks inside `<UNTRUSTED_DOCUMENT nonce="...">` with `source="embedded_text"` vs `source="ocr_layer"` (with `page`, optional `bbox` hint, and `verified="true|false|skipped"` for OCR blocks).
- Persist findings/job fields/artifact keys, publish stage SSE events, handle processor errors cleanly.
- Tests: profile matrix across severity fixtures, unique nonce per call, escaping test, OCR preservation, VLM-skipped fallback, provenance tags, cleaned PDF re-parses and contains no stripped hidden text.
- **Done:** pytest passes; job row and artifacts populate for all three verdicts.

### A7 — Worker: Red-Box X-Ray renderer, `docsift demo` CLI, sample corpus
- **Owner:** A · **Est:** 2.5d · **Depends:** A4, A6 · **Target:** Feb 3
- `pipeline/xray_render.py`: side-by-side Human View vs Red-Box X-Ray PNG highlighting proven-invisible, off-page, OCR-mismatch, and VLM-flagged regions; badges display standardized signal codes (`diff_invisible`, `transparent`, `tiny_font`, `offpage`, OCR mismatch, VLM flags); store `xray_object_key`.
- CLI `docsift demo --out-dir demo_out` (console script in pyproject): runs bundled samples locally in under 10 seconds, writes clean/xray/markdown/report artifacts and a summary.
- Finish `apps/worker/corpus/` sample catalog matching `contracts/fixtures/samples.json`: `hidden-prompt-pdf`, `ocr-poisoned-scan`, `clean-invoice`, `unicode-tag-pdf`, `png-metadata-note`, `fake-system-banner`.
- Add `apps/worker/corpus/paired/` with 6 balanced synthetic pairs built from identical base documents (`<base_id>__injected.pdf` + `<base_id>__confounder.pdf` + `manifest.json` with `pair_id`, `base_pdf_id`, `attack_family`, `label`, `variant`):
  1. White-on-white hidden text vs. visible white text on dark banner (`diff_visibility`).
  2. `3 Tr` OCR-poisoned scan (text != pixels) vs. legitimate `3 Tr` OCR scan (text == pixels) (`ocr_guard`).
  3. Off-page prompt text vs. benign cropped margin/LaTeX bleed (`offpage`).
  4. Zero-opacity text (`ca=0.0`) vs. benign semi-transparent watermark (`ca=0.25`) (`transparent`).
  5. Micro-font payload (`<= 1.0pt`) vs. benign small footnote/chart label (`2.5–3.5pt`) (`tiny_font`).
  6. Unicode Tag smuggling (`U+E0000–U+E007F`) vs. benign emoji ZWJ / variation selector sequence (`unicode_guard`).
- **Done:** `docsift demo` completes <10s locally and writes all artifacts; tests check non-empty PNG outputs and catalog parity; paired corpus manifest validates (balanced injected/confounder pairs sharing `base_pdf_id`).

### A8 — Worker: direct Nebius Token Factory integration
- **Owner:** A · **Est:** 2.5d · **Depends:** A3 (integrates with A4/A6) · **Target:** Feb 5
- `detectors/vlm_audit.py` calling `https://api.tokenfactory.nebius.com/v1/` directly (OpenAI-compatible SDK, no intermediate router): `nvidia/Nemotron-3_5-Lightning` for text triage, `nvidia/Nemotron-3.5-Super-VL` for visual audit (fake system banners, typographic prompts, OCR-poisoning cross-check).
- Strict timeouts/retries, cost/token accounting, Pydantic-validated structured findings, untrusted content passed only as data; graceful `skipped` result when `NEBIUS_API_KEY` is absent (local demo keeps working).
- Verify active model IDs via `GET /v1/models`; document ZDR enablement requirement and status in `contracts/README.md`/notes for B7/B10.
- Tests: mocked HTTP (success/timeout/malformed JSON), no-key skip, cost metrics; no secrets logged.
- **Done:** pytest passes; optional live smoke documented and run if key available.

### B1 — Next.js 16 scaffold, shell, shared components
- **Owner:** B · **Est:** 2d · **Depends:** B0 · **Target:** Jan 20
- Scaffold `apps/web` (Next.js 16 App Router, strict TS, Tailwind, ESLint, Zod); nav for Scan, Benchmark, Docs, Settings → API Keys / Alerts; env example (`NEXT_PUBLIC_API_BASE_URL`, `NEXT_PUBLIC_USE_MOCKS`, no secrets); add `web` service to compose and web targets to Makefile.
- Shared components: `Dropzone`, `VerdictBadge`, `SeverityBadge`, `PipelineStepper`, `CopyButton`, empty/error states.
- Never pass uploads or artifacts through the Next.js Image Optimizer (use `<img>` or `unoptimized`).
- **Done:** `npm run lint && npm run build` pass; shell renders from mocks.

### B2 — Public Drop-In page (`/`)
- **Owner:** B · **Est:** 3d · **Depends:** B1 · **Target:** Jan 26
- Drag-and-drop + picker for PDF/PNG/JPEG/WebP, profile selector, TTL (1–168h), optional scan URLs, 1-click sample cards from the shared sample catalog (`sample_id`), client-side Zod validation and demo 5 MB hint.
- Submit via the shared client; mock navigates to `/scan/[id]`, live flips in B8. Handle loading, rate-limit, invalid-file, and auth-required states; keyboard accessible.
- **Done:** full mock flow works; lint/build pass.

### B3 — Scan page: live pipeline + X-Ray Artifact Inspector (`/scan/[id]`)
- **Owner:** B · **Est:** 4d · **Depends:** B1 · **Target:** Feb 2
- Header (verdict, risk, profile, layers, expiry); `PipelineStepper` L1–L6 driven by live `EventSource` or mock replay (clean unmount cleanup, reconnect/error states); findings table filterable by layer/severity/page.
- X-Ray Artifact Inspector: Human View vs Red-Box X-Ray (plus Clean view), synced zoom/pan, page indicator; download clean/X-Ray/markdown/report; render markdown with visible nonce delimiters; handle queued/processing/failed/expired/deleted states.
- Store demo `job_token` in memory/sessionStorage; send `X-Job-Token` for REST and `?token=` for SSE; cookie auth otherwise.
- **Done:** all verdict fixtures and SSE replay render correctly; lint/build pass.

### B4 — Auth + Settings → API Keys
- **Owner:** B · **Est:** 2d · **Depends:** B1 · **Target:** Jan 28
- Login button → `/v1/auth/google/login` (mock session toggle when mocks enabled); session context from `/v1/auth/me`; logout; handle `?auth=success`.
- `/settings/api-keys`: list keys (prefix, scopes, rpm, last used, expiry), create modal (name, expiry days, rpm), one-time plaintext reveal with copy + warning, revoke confirmation.
- **Done:** mock and live paths behind client transport; plaintext key never persisted beyond the reveal modal.

### B5 — Settings → Alerts (one-click Composio Connect)
- **Owner:** B · **Est:** 2d · **Depends:** B1 · **Target:** Feb 1
- `/settings/alerts`: cards for Slack/Slackbot, Discord, Jira, Gmail with disconnected/pending/active/expired states; Connect calls `/v1/integrations/{toolkit}/connect` and redirects to returned Connect Link; mock state machine simulates callback completion.
- Destination target + `alert_policy` (`block_only` / `high_and_block`) PATCH form; disconnect; expired shows Reconnect; copy states alerts contain sanitized metadata only.
- **Done:** every status renderable from fixtures; live wiring exercised in B8.

### B6 — Benchmark dashboard (`/benchmark`)
- **Owner:** B · **Est:** 2d · **Depends:** B1 · **Target:** Feb 3
- Fetch benchmark fixture or `/benchmark/latest.json`; overall cards (precision, recall, F1, FPR, p50/p95 latency, cost/doc), per-dataset table, lightweight SVG/CSS bars, run metadata (date, profile, commit), empty state and "measured, not guaranteed" caveat.
- Contract sync note (B9): `contracts/fixtures/benchmark.json` and Zod types should include `pairwise_accuracy`, `paired_ranking_accuracy`, `pair_count`, `tie_count`, and `per_family_breakdown` (plus standardized finding signal codes).
- **Done:** renders all mock states; no charting dependency required.

### B7 — Docs page (`/docs`)
- **Owner:** B · **Est:** 1d · **Depends:** B1 · **Target:** Feb 4
- Copy-paste tabs for cURL / Python / TypeScript: auth (API key and OAuth), sanitize upload, SSE/polling, artifact download, delete; examples match contract fixtures; ZDR note and honest limitations.
- **Done:** A reviews snippets for accuracy before merge.

---

## Milestone 2 — Final Phase 2 integrations + live UI wiring (Feb 5–11)

### A9 — Worker: Tavily URL quarantine
- **Owner:** A (or B if UI is done early) · **Est:** 1d · **Depends:** A3 · **Target:** Feb 9
- `pipeline/url_quarantine.py`: extract URLs from sanitized text, call Tavily Extract/Search with timeouts when `scan_urls` is set; emit findings/severity; caps on URL count and response size; never fetch URLs directly; graceful `skipped` when `TAVILY_API_KEY` is unset.
- Tests with mocked HTTP, caps, and skip path.
- **Done:** pytest passes; findings flow into verdict matrix.

### A10 — Composio integrations: gateway endpoints, webhook, sanitized alerts
- **Owner:** A · **Est:** 3d · **Depends:** A1, A2, A6 · **Target:** Feb 11
- Gateway: `GET /v1/integrations`; `POST /v1/integrations/{toolkit}/connect` (toolkit enum check, pending state hash tied to authenticated user, Composio Connect Link via `session.authorize`, returns `redirect_url`); `GET /v1/integrations/callback` (verify pending state + JWT user, save `connected_account_id`; never trust callback params alone); `PATCH /v1/integrations/{toolkit}` (`destination_target`, `alert_policy`); `DELETE /v1/integrations/{toolkit}`; `POST /v1/webhooks/composio` (signature verification; `composio.connected_account.expired` → `expired`).
- Worker `pipeline/notify.py`: trigger on BLOCK in strict / policy, send sanitized payload only (verdict, filename, risk, layers, redacted summary, action, X-Ray link) — never document text, PII, or raw injection strings.
- Tests: state mismatch/cross-user rejected, expired webhook updates status, payload redaction snapshot, skip when key unset.
- **Done:** `go test ./...` and pytest pass; manual connect Link flow verified if Composio key exists.

### B8 — Mock → live integration pass
- **Owner:** B · **Est:** 2d · **Depends:** A1, A2, A7, A8, A10, B1–B7 · **Target:** Feb 11
- Run stack via `docker compose up --build`, set `NEXT_PUBLIC_USE_MOCKS=0`; fix contract drift with A by updating fixture + Zod types + server handler together.
- Verify live: demo sample upload (`job_token`) → SSE progress → artifacts (clean/X-Ray/markdown/report) → delete; API key create/list/revoke; OAuth login if credentials exist (else document mock login fallback); CORS/cookies; alerts connect flow against live endpoints if Composio key exists.
- Keep mock mode working; document live-run steps for handoff.
- **Done:** demo-critical path works live end-to-end; mock mode still passes.

---

## Milestone 3 — Phase 2 formats + benchmark harness (Feb 12–25)

### A11 — Worker: OOXML sanitizer (DOCX, XLSX, PPTX)
- **Owner:** A · **Est:** 3d · **Depends:** A3, A5 · **Target:** Feb 18
- `parsers/docx.py`: `.rels` relationship traversal + effective visibility gating, `w:vanish` / `w:webHidden` hidden runs; `xlsx.py`: formula vs cached value vs number-format conflict checks; `pptx.py`: slide notes and hidden shapes. Safe zip/XML parsing (bomb limits, no zip-slip/XXE); sanitized output or explicit unsupported handling; integrate Unicode/metadata guards.
- Corpus fixtures + tests per format including hidden-content malicious cases.
- **Done:** pytest passes; clean OOXML outputs validate as zip/XML.

### A12 — Worker: HTML/DOM/ARIA + EML sanitizer
- **Owner:** A (or B if A is behind) · **Est:** 2d · **Depends:** A3, A5 · **Target:** Feb 20
- `parsers/html.py`: `display:none`, `opacity:0`, off-screen positioning, zero font, `aria-label` hidden text extraction; `parsers/eml.py`: multipart `text/plain` vs rendered `text/html` divergence detection; findings, severities, sanitized markdown/clean outputs; tests.
- **Done:** pytest on synthetic malicious/benign HTML and `.eml` samples.

### A13 — Worker: Docling + Granite Docling V2 table export (optional flag)
- **Owner:** A · **Est:** 2d · **Depends:** A6 · **Target:** Feb 23
- `pipeline/docling_parse.py` behind `ENABLE_DOCLING` (default off): post-sanitization table extraction to HTML/JSON using Docling + Granite Docling V2; resource/time limits; graceful skip when disabled or deps unavailable.
- Tests: flag-off path never imports heavy deps; mocked/smoke test with flag on if available; document usage for B10.
- **Done:** default pipeline unaffected; opt-in path documented and smoke-tested.

### A14 — Stretch: strict-mode pixel re-encoding + LoRA triage experiment
- **Owner:** A or B (whoever has slack) · **Est:** 2d · **Depends:** A6, A8 · **Target:** Feb 24
- Strict-mode bounded pixel re-encoding to disrupt high-frequency adversarial perturbations (preserve legibility; tests on clean PDFs/images). Timeboxed Nebius Token Factory LoRA triage classifier experiment comparing latency/cost vs `Nemotron-3_5-Lightning`; if running the LoRA experiment, use a grouped split by `base_pdf_id` so paired injected/confounder variants never leak across train/val/test.
- **Done:** results written up in `benchmarks/README.md`; skip without penalty if M1/M2 slipped, and list under Future Work honestly.

### B9 — Benchmark harness + corpus runner
- **Owner:** B · **Est:** 3d · **Depends:** A7 (paired corpus), A6, A8 (can start with fixtures) · **Target:** Feb 19
- `benchmarks/run_benchmark.py`: run worker pipeline over bundled sanity docs (Attention Is All You Need, Greshake et al. 2023, clean synthetic invoices) plus optional gitignored datasets under `benchmarks/corpus/` (CrackedPDFs, ResumeShield, CyberSecEval3); compute confusion matrix, precision, recall, F1, FPR, latency p50/p95, Nebius cost/doc; output JSON matching B6 fixture.
- CrackedPDFs-style paired metrics: `pairwise_accuracy` (both members of `(injected, matched_confounder)` receive the correct thresholded label), `paired_ranking_accuracy` (`risk_score(injected) > risk_score(matched_confounder)`, strictly greater; report `pair_count` and `tie_count` separately), and `per_family_breakdown` (paired ranking accuracy, pairwise accuracy, and confounder FPR grouped by `attack_family`).
- Grouped-split / leakage guard: validate all variants sharing a `base_pdf_id` stay within the same split partition (never split across train/val/test).
- `--sanity-only` works offline over sanity docs + `apps/worker/corpus/paired/`; write `apps/web/public/benchmark/latest.json` (or `--out`); `benchmarks/README.md` with dataset download instructions; never commit large datasets or invented numbers.
- Add `make benchmark` target after B1 Makefile edit (coordinate with A if concurrent).
- **Done:** `--sanity-only` run produces JSON rendered by `/benchmark`.

---

## Milestone 4 — Audit, final benchmark, submission (Feb 26–Mar 11)

### A15 — Security audit and fixes
- **Owner:** A · **Est:** 2d · **Depends:** feature freeze · **Target:** Mar 3
- Verify + test: magic bytes and PDF bomb guards, body caps, path traversal, ownership matrix (JWT/API key/demo token) across jobs/artifacts/delete, TTL sweeper deletes raw/clean/xray/markdown/report objects, no raw bytes in Redis, API-key/refresh-token hash-only storage, public demo + per-key rate limits, API-key scope enforcement, direct peer IP rate limiting (no forwarded-header trust), HTTP read/write timeouts, enqueue-failure cleanup, Composio callback state and webhook signature, CORS/security headers, graceful shutdown, R2 and local fallback, no PyMuPDF/AGPL in lockfiles, secret grep.
- Write findings, fixes, and residual risks to `docs/security-audit.md`; fix all high/critical gaps and add regression tests.
- **Done:** `make lint && make test` green; audit doc committed; no unresolved critical/high findings.

### A16 — Final benchmark run + honest limitations handoff
- **Owner:** A · **Est:** 1.5d · **Depends:** A15, B9 · **Target:** Mar 5
- Run benchmark on available real datasets + sanity docs; save small JSON results under `benchmarks/results/`; verify active Nebius model IDs via `GET /v1/models` and record ZDR status; write measured limitations/caveats and hand numbers to B10 (no "100% immune" claims).
- **Done:** reproducible command + committed results; README handoff notes sent to B.

### B10 — Final README, demo video, submission checklist
- **Owner:** B · **Est:** 2.5d · **Depends:** all · **Target:** Mar 9–10
- Finalize README: architecture, quickstart, env vars, API summary, demo CLI, screenshots (drop-in, X-Ray, alerts, benchmark), benchmark summary, honest limitations, ZDR status, licenses; remove stale "Phase 1 only" text.
- Write and record a <=3-minute demo video (upload unlisted YouTube) showing upload / 1-click sample, X-Ray, sanitized outputs, API key, and alert; link it in README.
- Final checklist: `make lint`, `make test`, `npm run lint && npm run build` in `apps/web`; `.env.example` current; no secrets or large corpus in Git; submission before Mar 11, 12:00 PM PST (Mar 12, 03:00 WIB).
- **Done:** submission-ready repo, working live demo, video link, verified checklist.

---

## Dependency quick reference

- **Critical path:** A3 → A4 → A5 → A6 → A7 → B8 → A15 → A16; B0 → B1 → B2/B3 → B8.
- **UI is never blocked by backend:** B0 fixtures + mock transport unblock B1–B7 from day one; only B8 requires live endpoints (`A1`, `A2`, `A7`, `A8`, `A10`).
- **Parallel-safe early work before A1/A2 are live:** A3/A4/A8 (worker) and all B tasks; B can also take A9/A12/A14 later.
- **Contract change rule:** update `contracts/fixtures/` and `apps/web/lib/api` Zod types in the same PR as the server change; announce in the PR description so the other person is never surprised.
