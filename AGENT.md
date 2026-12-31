# DocSift — Agent Contract (`agent.md`)

This file is the **binding operating contract** for any AI coding agent working in the **DocSift** repository. Read and follow every rule before proposing or editing code.

---

## 1. Mission & Non-Negotiable Architecture

DocSift is a **Multimodal Document Sanitizer Gateway** consisting of three services:
- **`apps/gateway`** — Go HTTP Gateway using **`chi`** (`github.com/go-chi/chi/v5`).
- **`apps/worker`** — Python 3.12 isolated sanitizer worker (private network only; **never** expose publicly).
- **`apps/web`** — Next.js 16 (TypeScript, Tailwind CSS) Drop-In UI & X-Ray Artifact Inspector.

### Explicit Scope Boundaries
- **Build:** MVP (PDF/PNG/JPEG/WebP, Google OAuth + JWT, API keys, R2 + local fallback + 24h TTL, Nebius Token Factory, Tavily, Composio, Benchmark tab) and Phase 2 (OOXML `.rels` sanitizer, `Docling` + `Granite Docling V2`, LoRA triage classifier, strict-mode pixel re-encoding).
- **Do NOT build:** Multi-tenant / multi-org RBAC, SAML/SCIM SSO, usage-based billing, or subscription metering.

---

## 2. Hard Security & Privacy Invariants

1. **Direct Nebius Token Factory Only:**
   - Call `https://api.tokenfactory.nebius.com/v1/` directly using `NEBIUS_API_KEY`.
   - **NEVER** route Nebius calls through third-party proxies/aggregators (e.g., OpenRouter).
   - Default models: `nvidia/Nemotron-3_5-Lightning` (fast text triage) and `nvidia/Nemotron-3.5-Super-VL` (visual multimodal audit).
2. **Never Store Raw File Bytes in Redis:**
   - Redis queues **metadata JSON only** (`job_id`, `storage_key`, `profile`, `mime_type`, `scan_urls`).
3. **Storage Fallback & 24h Default TTL:**
   - If all `R2_*` env vars are set, use Cloudflare R2 (S3v2-compatible).
   - If **any** `R2_*` env var is missing, fall back automatically to local disk (`LOCAL_STORAGE_PATH`, mode `0700`) and emit a structured warning log.
   - Default TTL **MUST** be `24 hours` (`DEFAULT_TTL_HOURS=24`) unless explicitly configured by the user (`1–168` hours).
   - Always generate random UUID object keys; **never** build storage paths directly from user-supplied filenames.
4. **Authentication & Secret Hygiene:**
   - Store **only `SHA-256` hashes** of API keys and refresh tokens in PostgreSQL; display plaintext API keys **exactly once** at creation time.
   - Always enforce `state` + PKCE on Google OAuth and short-lived (`15m`) HttpOnly access JWT cookies.
   - Every endpoint taking `{id}` (`GET /v1/jobs/{id}`, `GET /v1/artifacts/{id}/*`, `DELETE /v1/jobs/{id}`) **MUST** verify ownership.
   - **Never** leak `NEBIUS_API_KEY`, `TAVILY_API_KEY`, `COMPOSIO_API_KEY`, or JWT secrets to `apps/web`.
5. **Untrusted File Sandboxing:**
   - Go gateway **MUST** validate magic bytes (not just file extensions), enforce `http.MaxBytesReader`, and reject obvious PDF bombs.
   - Python worker **MUST** parse/render untrusted files inside a **one-shot subprocess** with `resource.setrlimit`, strict wall-clock timeout, and a `0700` temp directory deleted inside a `finally` block.
   - Next.js **MUST NOT** pass unsanitized user uploads through the Next.js Image Optimizer.
6. **Prompt Injection Output Framing:**
   - Always wrap sanitized Markdown in **random per-request nonce-tagged delimiters** (`<UNTRUSTED_DOCUMENT nonce="...">...</UNTRUSTED_DOCUMENT>`) with XML escaping of untrusted content.
7. **License Compliance:**
   - **DO NOT** add `PyMuPDF` (`fitz`) or other AGPL dependencies. Use **`pikepdf` (MPL-2.0)** + **`pypdfium2` (Apache-2.0/BSD-3-Clause)** + **`Pillow`**.

---

## 3. Code & Convention Rules

### Go (`apps/gateway`)
- Router: `chi.NewRouter()` with `RequestID`, `RealIP`, `Logger`, `Recoverer`, `Timeout`, and strict `CORS`.
- Database: `pgxpool` with parameterized queries only (no string interpolation).
- Errors: return structured JSON `{ "error": { "code": "...", "message": "...", "request_id": "..." } }`. Never expose stack traces or raw SQL errors.
- Graceful shutdown using `signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)`.

### Python (`apps/worker`)
- Python 3.12+, strict typing, Pydantic v2 models for all job/finding/report schemas.
- Async-safe I/O with explicit timeouts on every external HTTP call (Nebius, Tavily, Composio).
- Tiered execution: run deterministic L1–L3 checks **before** calling Nebius LLMs to minimize latency and token cost.

### TypeScript / Next.js (`apps/web`)
- Next.js 16 App Router, strict TypeScript, Zod validation on forms/API responses.
- Use `EventSource` for `/v1/jobs/{id}/stream` SSE updates with clean unmount cleanup.

---

## 4. Verification Checklist Before Finishing Any Task

- [ ] `go vet ./... && go test ./...` passes in `apps/gateway`
- [ ] `pytest` passes in `apps/worker`
- [ ] `npm run lint && npm run build` passes in `apps/web`
- [ ] No secrets, API keys, or real user documents committed to Git
- [ ] Both Cloudflare R2 and local-disk fallback paths remain functional
- [ ] README / docs accurately reflect honest security limitations (no "100% immune" claims)