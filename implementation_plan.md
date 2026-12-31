# DocSift — Implementation Plan
**Multimodal Document Sanitizer Gateway for AI Agents & RAG**

> **Tagline:** *Drop-in Content Disarm & Reconstruction (CDR) + Multimodal Prompt Injection Shield before untrusted documents ever reach your RAG or AI agents.*

---

## 1. Executive Summary & Scope

DocSift combines three cohesive layers:
1. **Go Edge HTTP Gateway (`chi`)** — untrusted ingress validation, rate limiting, Google OAuth + JWT authentication, API key management, SSE progress streaming, and storage abstraction (**Cloudflare R2** with automatic **local disk** fallback + default **24-hour** auto-delete TTL).
2. **Python Isolated Sanitizer Worker** — PDF structural analysis (`pikepdf`, `pypdfium2`, `Pillow`), Unicode/obfuscation scanning, *extracted text vs. visual render* diffing, Content Disarm & Reconstruction (CDR), and direct integration with **Nebius Token Factory** (`nvidia/Nemotron-3_5-Lightning` & `nvidia/Nemotron-3.5-Super-VL`), **Tavily** (URL quarantine), and **Composio** (alerts/tickets).
3. **Next.js Web Drop-In & X-Ray Inspector** — a *"VirusTotal for AI Documents"* interface featuring drag-and-drop uploads, 1-click sample payloads, live pipeline traces, and side-by-side *before vs. after* visual inspection.

### In Scope
- **MVP (Hackathon Target — Deadline March 11, 2027, 12:00 PM PST / March 12, 2027, 03:00 WIB):**
  - Upload PDF, PNG, JPEG, WebP + 1-click sample payloads.
  - Google OAuth + JWT sessions & API key management (generate, list, expiry, revoke).
  - Rate-limited public demo route + temporary sandbox keys + authenticated API key routes.
  - Cloudflare R2 object storage with **automatic fallback to local disk** when R2 env vars are unset.
  - **24-hour default auto-delete TTL** (configurable per request or via environment variable).
  - Tiered detection pipeline (`pikepdf` + `pypdfium2` + Unicode/NFKC/UTS #39 + `Nemotron-3_5-Lightning` + `Nemotron-3.5-Super-VL`).
  - Nonce-tagged delimiters (`<UNTRUSTED_DOCUMENT nonce="...">`) + XML escaping.
  - Outputs: Clean PDF (structural clean or high-risk rasterize & rebuild), Safe Markdown, Audit Report (JSON/Markdown).
  - URL quarantine via **Tavily Extract / Search** & alerts/tickets via **Composio**.
  - **X-Ray Artifact Inspector**, Live Pipeline Trace (SSE), and **Benchmark & Telemetry Dashboard**.
- **Phase 2 (Excluding Multi-Tenancy & Billing):**
  - Office OOXML (`DOCX`, `XLSX`, `PPTX`) sanitization via **`.rels`** relationship traversal + effective visibility gating (closing *extraction divergence*, referencing `arXiv:2611.05806` and formula/cached/number-format conflicts in XLSX).
  - Complex table reconstruction using **`Docling` (MIT) + `Granite Docling V2` (Apache 2.0, 500M/2B)**.
  - **LoRA text-triage classifier** fine-tuning on Nebius Token Factory to reduce text-layer latency and token costs.
  - Targeted pixel re-encoding (*Content Disarm*) against high-frequency steganographic/adversarial perturbations in `strict` mode.

### Out of Scope (Explicit Exclusions)
- Multi-tenant / multi-organization RBAC & enterprise SSO (SAML/SCIM).
- Usage-based metering, subscriptions, and payment billing.

---

## 2. System Architecture

```text
                        ┌──────────────────────────────────┐
                        │     Next.js 16 (TypeScript)      │
                        │  Drop-In UI · X-Ray · API Keys   │
                        └───────────────┬──────────────────┘
                                        │ HTTPS (JWT Cookie / Bearer)
                                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    Go HTTP Gateway (chi router)                         │
│  • Magic bytes & PDF bomb guard   • Google OAuth + JWT Auth             │
│  • API key hash validation        • Redis rate limiter (IP / Key)       │
│  • Ownership check (job_id)       • SSE progress stream proxy           │
│  • Storage Adapter: Cloudflare R2 ──(fallback)──▶ Local Disk + TTL 24h │
└──────────────────┬───────────────────────────────────┬──────────────────┘
                   │ Job metadata only                 │ Read/Write metadata
                   ▼                                   ▼
            ┌─────────────┐                    ┌──────────────┐
            │    Redis    │                    │  PostgreSQL  │
            │ Queue & TTL │                    │ Users/Keys/  │
            └──────┬──────┘                    │ Jobs/Reports │
                   │ Pop job                   └──────────────┘
                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│            Python 3.12 Isolated Sanitizer Worker (Private Net)          │
│  • Subprocess per-file (tmpfs 0700, memory/CPU/timeout limits)          │
│  • L1: pikepdf (MPL-2.0) + pypdfium2 + Pillow + OOXML .rels (Phase 2)   │
│  • L2: Unicode zero-width / tags / NFKC / homoglyph / bounded Base64    │
│  • L3: Extracted text vs. visual render diff                            │
│  • L4: Nebius Token Factory (DIRECT, no third-party router):            │
│        - nvidia/Nemotron-3_5-Lightning (fast text triage)               │
│        - nvidia/Nemotron-3.5-Super-VL (visual multimodal audit)         │
│  • L5: Tavily (URL quarantine) & Composio (Slack/Linear/Email alerts)   │
│  • L6: CDR Rebuild (Structural Clean / Rasterize / Docling Phase 2)     │
└─────────────────────────────────────────────────────────────────────────┘
```

### Nebius Token Factory Compliance
- Must call **`https://api.tokenfactory.nebius.com/v1/`** directly using `NEBIUS_API_KEY` (OpenAI-compatible SDK, **no third-party routers**).
- Enable **Zero Data Retention (ZDR)** in the Nebius Token Factory organization profile and document this status transparently in the README and UI.
- Verify active model IDs via `GET /v1/models` prior to deployment.

---

## 3. Monorepo Structure

```text
docsift/
├── docker-compose.yml              # Go gateway, Python worker, Redis, Postgres, (Next.js)
├── .env.example                    # Env template (optional R2, Nebius, Tavily, Composio, OAuth)
├── Makefile                        # Dev, lint, test, benchmark shortcuts
├── LICENSE                         # MIT or Apache-2.0 (OSI-approved at repo root)
├── README.md
├── Implementation_plan.md
├── agent.md
├── apps/
│   ├── gateway/                    # Go HTTP Gateway (chi)
│   │   ├── cmd/server/main.go
│   │   ├── internal/
│   │   │   ├── config/             # Env validation & 24h default TTL
│   │   │   ├── http/
│   │   │   │   ├── router.go       # chi router, middleware stack, route groups
│   │   │   │   ├── middleware/     # JWT auth, API key, rate limit, security headers, req_id
│   │   │   │   └── handlers/       # auth, apikeys, sanitize, jobs, artifacts, demo, health
│   │   │   ├── storage/            # Interface + R2 (S3v2) + LocalDisk fallback + TTL sweeper
│   │   │   ├── queue/              # Redis producer (metadata only, NEVER raw PDF bytes)
│   │   │   ├── repo/               # PostgreSQL (pgxpool) queries
│   │   │   └── security/           # Magic bytes, PDF bomb pre-check, API key hashing
│   │   ├── go.mod
│   │   └── Dockerfile
│   ├── worker/                     # Python 3.12 Isolated Sanitizer Worker
│   │   ├── app/
│   │   │   ├── main.py             # Redis consumer loop + graceful shutdown
│   │   │   ├── config.py           # Pydantic Settings (Nebius, Tavily, Composio, R2/local)
│   │   │   ├── storage.py          # R2 (boto3) / LocalDisk fallback adapter
│   │   │   ├── sandbox.py          # Subprocess runner (0700 tempdir, rlimit, timeout, cleanup)
│   │   │   ├── pipeline/
│   │   │   │   ├── orchestrator.py # Tiered execution + SSE event publisher
│   │   │   │   ├── pdf_inspect.py  # pikepdf structure + pypdfium2 render + text diff
│   │   │   │   ├── unicode_scan.py # Zero-width, tag chars, NFKC, confusables, bounded decode
│   │   │   │   ├── nebius_ai.py    # Direct Token Factory (Lightning + Super VL)
│   │   │   │   ├── url_quarantine.py # Tavily Extract & Search
│   │   │   │   ├── cdr_rebuild.py  # Structural clean, high-risk rasterize, nonce markdown
│   │   │   │   ├── ooxml_scan.py   # [Phase 2] DOCX/XLSX/PPTX .rels & visibility gate
│   │   │   │   ├── docling_parse.py # [Phase 2] Docling + Granite Docling V2 table export
│   │   │   │   └── notify.py       # Composio alert/ticket trigger
│   │   │   └── schemas.py          # Pydantic v2 models
│   │   ├── tests/
│   │   ├── pyproject.toml
│   │   └── Dockerfile
│   └── web/                        # Next.js 16 (TypeScript, Tailwind)
│       ├── app/
│       │   ├── page.tsx            # Public drop-in scanner + 1-click samples
│       │   ├── scan/[id]/page.tsx  # Live SSE trace + X-Ray Artifact Inspector
│       │   ├── benchmark/page.tsx  # Telemetry & F1/Recall/FPR/cost dashboard
│       │   ├── settings/api-keys/page.tsx # Google login + JWT + API key manager
│       │   └── docs/page.tsx       # Copy-paste cURL / Python / TS integration snippets
│       ├── components/             # Dropzone, XRayViewer, PipelineStepper, VerdictBadge
│       ├── package.json
│       └── Dockerfile
├── db/
│   └── migrations/                 # SQL migrations (users, api_keys, jobs, findings)
└── benchmarks/
    ├── corpus/                     # Synthetic benign & injected PDF/image/OOXML fixtures
    └── run_benchmark.py            # Objective F1 / Recall / FPR / Latency / Cost evaluator
```

---

## 4. Storage Design (Cloudflare R2 + Local Disk Fallback + 24h Auto-Delete)

### Storage Interface Contract (Go & Python)
```text
Put(ctx, key, reader, size, contentType) -> error
Get(ctx, key) -> ReadCloser, error
Delete(ctx, key) -> error
PresignGet(ctx, key, expiry) -> string, error   // R2 presigned URL or gateway streaming route
```

### Backend Selection Logic (Startup)
1. Check required R2 environment variables:
   - `R2_ACCOUNT_ID`
   - `R2_ACCESS_KEY_ID`
   - `R2_SECRET_ACCESS_KEY`
   - `R2_BUCKET_NAME`
2. If **all** are populated → initialize **Cloudflare R2** (S3-compatible endpoint `https://<account_id>.r2.cloudflarestorage.com`).
3. If **any** are missing → log a structured warning (`storage.mode=local_fallback`) and initialize **Local Disk** storage at `LOCAL_STORAGE_PATH` (default `/data/docsift-storage`, permissions `0700`, strict path-traversal guard).

### Auto-Delete TTL Policy (Default: 24 Hours)
- Global default: `DEFAULT_TTL_HOURS=24` (code-level fallback constant: `24 * time.Hour`).
- Users may pass `ttl_hours` on `POST /v1/sanitize` (clamped between `1` and `168` hours; defaults to `24` if omitted).
- **Dual Cleanup Strategy:**
  1. **Go TTL Sweeper goroutine** runs every 15 minutes: queries `SELECT id, raw_object_key, clean_object_key, report_object_key FROM jobs WHERE expires_at <= NOW() AND deleted_at IS NULL`, deletes objects from R2/local disk, then sets `deleted_at = NOW()`.
  2. **R2 Lifecycle Rule** (optional bucket-level safety net) deletes objects under `uploads/` and `artifacts/` after the max retention period.
  3. **Manual Delete (`DELETE /v1/jobs/{id}`)** is exposed in both the UI and API for instant purging.
- Raw input files (`raw_object_key`) can optionally be purged immediately after processing in `strict` mode via `delete_raw_immediately=true`.

---

## 5. Authentication: Google OAuth + JWT + API Keys

### Web User Flow (Google OAuth + JWT)
1. `GET /v1/auth/google/login` — redirect to Google OAuth 2.0 (random `state` stored in HttpOnly cookie + `PKCE`).
2. `GET /v1/auth/google/callback` — exchange `code`, verify ID token (`email_verified=true`), upsert user into `users`.
3. Issue token pair:
   - **Access JWT** (`HS256`/`EdDSA`, short TTL `15m`) stored in `HttpOnly; Secure; SameSite=Lax` cookie.
   - **Refresh Token** (opaque 32-byte random, SHA-256 hashed in DB, TTL `7d`) rotated on `POST /v1/auth/refresh`.
4. `POST /v1/auth/logout` — revoke refresh token and clear cookies.

### External Application Integration (API Keys)
- Authenticated users create API keys via `POST /v1/api-keys` (name, optional expiry defaulting to 90 days, optional per-minute rate limit).
- Format: `ds_live_<prefix_8_char>_<secret_32_byte_base62>`.
- **Database stores only `key_prefix` + `SHA-256(full_key)`** — plaintext is returned **once** upon creation.
- Clients authenticate via `Authorization: Bearer ds_live_...` or `X-API-Key: ds_live_...`.
- **Public Demo Route (Unauthenticated):**
  - `POST /v1/demo/sanitize` protected by strict Redis per-IP rate limiting, tighter limits (max 5 MB, 3 pages), and cached results for built-in 1-click samples.

---

## 6. Database Schema (PostgreSQL)

```sql
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    google_sub      TEXT UNIQUE NOT NULL,
    email           TEXT UNIQUE NOT NULL,
    name            TEXT NOT NULL,
    avatar_url      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      TEXT UNIQUE NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE api_keys (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    key_prefix      TEXT NOT NULL,
    key_hash        TEXT UNIQUE NOT NULL,
    scopes          TEXT[] NOT NULL DEFAULT ARRAY['sanitize:write', 'jobs:read'],
    rate_limit_rpm  INT NOT NULL DEFAULT 30,
    last_used_at    TIMESTAMPTZ,
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE jobs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID REFERENCES users(id) ON DELETE SET NULL, -- NULL for public demo
    api_key_id          UUID REFERENCES api_keys(id) ON DELETE SET NULL,
    client_ip_hash      TEXT,
    filename_sanitized  TEXT NOT NULL,
    mime_type           TEXT NOT NULL,
    file_size_bytes     BIGINT NOT NULL,
    page_count          INT,
    profile             TEXT NOT NULL CHECK (profile IN ('strict', 'balanced', 'audit')),
    status              TEXT NOT NULL CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
    verdict             TEXT CHECK (verdict IN ('ALLOW', 'SANITIZED', 'BLOCK')),
    risk_score          DOUBLE PRECISION,
    layers_triggered    TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    storage_backend     TEXT NOT NULL CHECK (storage_backend IN ('r2', 'local')),
    raw_object_key      TEXT,
    clean_object_key    TEXT,
    report_object_key   TEXT,
    metrics_json        JSONB,
    error_code          TEXT,
    ttl_hours           INT NOT NULL DEFAULT 24,
    expires_at          TIMESTAMPTZ NOT NULL,
    deleted_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at        TIMESTAMPTZ
);

CREATE TABLE job_findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id          UUID NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    page            INT,
    finding_type    TEXT NOT NULL,
    layer           TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    region_hint     TEXT,
    excerpt         TEXT,
    action_taken    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_jobs_expires ON jobs(expires_at) WHERE deleted_at IS NULL;
CREATE INDEX idx_jobs_user ON jobs(user_id, created_at DESC);
CREATE INDEX idx_findings_job ON job_findings(job_id);
```

---

## 7. API Endpoint Contract (Go `chi` Router)

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /healthz` / `GET /readyz` | Public | Health check & readiness (DB, Redis, Storage mode). |
| `GET /v1/auth/google/login` | Public | Start Google OAuth 2.0 + PKCE flow. |
| `GET /v1/auth/google/callback` | Public | OAuth callback → set JWT cookie & redirect. |
| `POST /v1/auth/refresh` | Refresh cookie | Rotate refresh token & issue new access JWT. |
| `POST /v1/auth/logout` | JWT / cookie | Revoke session & clear cookies. |
| `GET /v1/auth/me` | JWT | Current user profile. |
| `POST /v1/api-keys` | JWT | Create API key (plaintext shown once). |
| `GET /v1/api-keys` | JWT | List API keys (prefix, expiry, last_used only). |
| `DELETE /v1/api-keys/{id}` | JWT | Revoke user-owned API key. |
| `POST /v1/demo/sanitize` | Public *(rate-limited)* | Demo upload (max 5 MB / 3 pages) or `sample_id`. |
| `POST /v1/sanitize` | JWT **or** API Key | Multipart upload (`file`, `profile`, `ttl_hours`, `scan_urls`). Returns `202 Accepted` + `job_id`. |
| `GET /v1/jobs` | JWT | Current user's scan history. |
| `GET /v1/jobs/{id}` | Owner *(JWT / API Key / demo token)* | Status, verdict, findings, latency & cost metrics. |
| `GET /v1/jobs/{id}/stream` | Owner | SSE progress stream per pipeline layer. |
| `GET /v1/artifacts/{id}/clean` | Owner | Download Clean PDF / Clean file (R2 presign or stream). |
| `GET /v1/artifacts/{id}/markdown` | Owner | Safe Markdown with nonce-tagged delimiter. |
| `GET /v1/artifacts/{id}/report` | Owner | Full JSON audit report. |
| `DELETE /v1/jobs/{id}` | Owner | Immediate object deletion (R2/local) + DB soft-delete. |

---

## 8. Execution Roadmap (Target: March 11, 2027)

### Phase 1 — Foundation & Auth (Weeks 1–2: Jan 1–14, 2027)
- Set up monorepo, `docker-compose.yml` (Go, Python worker, Redis, Postgres), and SQL migrations.
- Implement Go `chi` gateway: `healthz`, Google OAuth + JWT, API key management, Redis rate limiter.
- Implement Storage Adapter: **R2 + Local Disk fallback + 24h TTL Sweeper**.

### Phase 2 — Python Core Sanitizer & Nebius Integration (Weeks 3–5: Jan 15–Feb 4, 2027)
- Subprocess sandbox runner (`0700` tempdir, memory/CPU/timeout limits, guaranteed cleanup).
- `pikepdf` (MPL-2.0) structural inspector, `pypdfium2` renderer, and Unicode/NFKC/confusable scanner.
- Direct **Nebius Token Factory** calls: `Nemotron-3_5-Lightning` (triage) & `Nemotron-3.5-Super-VL` (visual audit).
- CDR Rebuild (structural clean & high-risk rasterize) + nonce-tagged Safe Markdown.
- **Tavily** (URL quarantine) & **Composio** (`BLOCK` alerts / review tickets).

### Phase 3 — Next.js Web UI & X-Ray Inspector (Week 6: Feb 5–11, 2027)
- Public Drop-In page + 1-click sample payloads.
- Live SSE Pipeline Stepper & **X-Ray Artifact Inspector** (Original vs. Findings vs. Clean).
- Settings/API Keys page (Google Sign-In) + copy-paste cURL/Python/TS integration snippets.

### Phase 4 — Phase 2 Features (Non-Billing / Non-Multi-Tenant) (Weeks 7–8: Feb 12–25, 2027)
- **OOXML Sanitizer (`DOCX`, `XLSX`, `PPTX`):** `.rels` graph traversal, effective visibility gate, and XLSX formula vs. cached value vs. number-format conflict detection.
- **Advanced Table Reconstruction:** optional **`Docling` (MIT) + `Granite Docling V2` (Apache 2.0)** integration for post-sanitization HTML/JSON table exports.
- **LoRA Triage Classifier** (Nebius Token Factory experiment) to reduce text-layer cost and latency.
- **Strict-Mode Pixel Re-Encoding** to disrupt high-frequency steganographic/adversarial payloads.

### Phase 5 — Benchmark, Hardening & Submission (Weeks 9–10: Feb 26–Mar 11, 2027)
- Run `benchmarks/run_benchmark.py` on benign + injected PDF/image/OOXML fixtures: measure Precision, Recall, F1, False Positive Rate, latency, and Nebius cost per document.
- Security audit (magic bytes, path traversal, ownership checks, ZDR enabled on Nebius).
- Finalize README (MIT/Apache-2.0 license, honest sanitizer limitations) and record **≤ 3-minute** YouTube demo before **March 11, 2027**.

---

## 9. Mandatory Best Practices by Technology

| Technology | Key Best Practices |
| :--- | :--- |
| **Go (`chi`)** | Use `chi.NewRouter()` with standard middleware (`RequestID`, `RealIP`, `Logger`, `Recoverer`, `Timeout`, `CORS`). Validate magic bytes (`http.DetectContentType` + custom PDF header check), cap body sizes (`http.MaxBytesReader`), use parameterized SQL via `pgxpool`, and implement graceful shutdown (`signal.NotifyContext`). |
| **Auth (OAuth + JWT)** | Enforce `state` + PKCE on OAuth, short-lived JWT (`15m`) in HttpOnly cookies, rotating hashed refresh tokens in DB, and **SHA-256-only storage** for API keys. |
| **Storage (R2 / Local)** | Single interface abstraction; **never** store PDF bytes in Redis; use random UUID object keys (never raw user filenames) to prevent path traversal and collisions. |
| **Python Worker** | Always process untrusted files inside a **one-shot subprocess** with `resource.setrlimit`, strict timeout, and `0700` temp directory removed in `finally`. Avoid `PyMuPDF` (AGPL) to keep the repo clean under MIT/Apache-2.0. |
| **Next.js 16 (TS)** | Never pass raw uploaded image bytes to the Next.js Image Optimizer prior to sanitization. Use `EventSource` for SSE, validate forms with Zod, and **never** expose `NEBIUS_API_KEY` or `TAVILY_API_KEY` in the client bundle. |