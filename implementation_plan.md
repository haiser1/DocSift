# DocSift — Implementation Plan
**Multimodal Document Sanitizer Gateway for AI Agents & RAG**

> **Tagline:** *Drop-in Content Disarm & Reconstruction (CDR) + Multimodal Prompt Injection Shield before untrusted documents ever reach your RAG or AI agents.*

---

## 1. Executive Summary & Scope

DocSift combines three cohesive layers:
1. **Go Edge HTTP Gateway (`chi`)** — untrusted ingress validation, rate limiting, Google OAuth + JWT authentication, API key management, SSE progress streaming, and storage abstraction (**Cloudflare R2** with automatic **local disk** fallback + default **24-hour** auto-delete TTL).
2. **Python Isolated Sanitizer Worker** — modular deterministic inspection (`parsers/` · `detectors/` · `corpus/`) using `pikepdf` (MPL-2.0), `pypdfium2`, and `Pillow` (**no AGPL/PyMuPDF**), Differential Rendering Visibility Proof, Benign OCR Layer Guard (`3 Tr`), Unicode/GlassWorm smuggling detection, Content Disarm & Reconstruction (CDR), and direct integration with **Nebius Token Factory** (`nvidia/Nemotron-3_5-Lightning` & `nvidia/Nemotron-3.5-Super-VL`), **Tavily** (URL quarantine), and **Composio** (*one-click* Connect Link alerts/tickets).
3. **Next.js Web Drop-In & X-Ray Inspector** — a *"VirusTotal for AI Documents"* interface featuring drag-and-drop uploads, 1-click sample payloads (`docsift demo` parity), live pipeline traces, and side-by-side **Human View vs. Red-Box X-Ray** visual inspection.

### In Scope
- **MVP (Hackathon Target — Deadline March 11, 2027, 12:00 PM PST / March 12, 2027, 03:00 WIB):**
  - Upload PDF, PNG, JPEG, WebP + 1-click sample payloads (`docsift demo`).
  - Google OAuth + JWT sessions & API key management (generate, list, expiry, revoke).
  - Rate-limited public demo route + temporary sandbox keys + authenticated API key routes.
  - Cloudflare R2 object storage with **automatic fallback to local disk** when R2 env vars are unset.
  - **24-hour default auto-delete TTL** (configurable per request or via environment variable).
  - Tiered detection pipeline:
    - **L1/L2 (Deterministic):** `pikepdf` + `pypdfium2` + `Pillow` **Differential Rendering Visibility Proof**, **Benign OCR Layer Guard (`3 Tr`)**, **Unicode Tags (`U+E0000`–`U+E007F`) & *GlassWorm* variation-selector / Bidi detection**, PNG `tEXt`/`zTXt`/`iTXt` & SVG metadata scrubbing, micro-font/off-page/PDF metadata audit.
    - **L3 (Visual vs. Text Diff & Red-Box X-Ray Generation).**
    - **L4 (Direct Nebius Token Factory):** `nvidia/Nemotron-3_5-Lightning` (fast text triage) + `nvidia/Nemotron-3.5-Super-VL` (multimodal visual audit for fake system banners, typographic prompts, and OCR-poisoning cross-checks).
  - Evidence-based severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) mapped cleanly to verdicts (`ALLOW`, `SANITIZED`, `BLOCK`).
  - Nonce-tagged delimiters (`<UNTRUSTED_DOCUMENT nonce="...">`) + XML escaping.
  - Outputs: Clean PDF (structural clean or high-risk rasterize & rebuild), Safe Markdown, Red-Box X-Ray PNG overlays, Audit Report (JSON/Markdown).
  - URL quarantine via **Tavily Extract / Search** & **one-click Composio Connect Link** alerts/tickets (Slack/Slackbot, Discord, Jira, Gmail).
  - **X-Ray Artifact Inspector**, Live Pipeline Trace (SSE), and **Benchmark & Telemetry Dashboard**.
- **Phase 2 (Excluding Multi-Tenancy & Billing):**
  - Office OOXML (`DOCX`, `XLSX`, `PPTX`) sanitization via **`.rels`** relationship traversal + effective visibility gating (closing *extraction divergence*, referencing `arXiv:2611.05806`), **`w:vanish` / `w:webHidden`** hidden runs in DOCX, and formula/cached/number-format conflict checks in XLSX (`arXiv:2608.25880v2`).
  - Additional ingestion formats: **HTML/DOM/ARIA** (`display:none`, `opacity:0`, off-screen, `aria-label`) and **`.eml` email multipart divergence** (`text/plain` vs. rendered `text/html`).
  - Complex table reconstruction using **`Docling` (MIT) + `Granite Docling V2` (Apache 2.0, 500M/2B)**.
  - **LoRA text-triage classifier** fine-tuning on Nebius Token Factory to reduce text-layer latency and token costs.
  - Targeted pixel re-encoding (*Content Disarm*) against high-frequency steganographic/adversarial perturbations in `strict` mode.

### Out of Scope (Explicit Exclusions)
- Multi-tenant / multi-organization RBAC & enterprise SSO (SAML/SCIM).
- Usage-based metering, subscriptions, and payment billing.
- AGPL dependencies (e.g., **do NOT use PyMuPDF/`fitz`**).

---

## 2. System Architecture

```text
                        ┌──────────────────────────────────┐
                        │     Next.js 16 (TypeScript)      │
                        │  Drop-In UI · X-Ray · API Keys   │
                        │  Settings → Alerts (1-Click)     │
                        └───────────────┬──────────────────┘
                                        │ HTTPS (JWT Cookie / Bearer)
                                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    Go HTTP Gateway (chi router)                         │
│  • Magic bytes & PDF bomb guard   • Google OAuth + JWT Auth             │
│  • API key hash validation        • Redis rate limiter (IP / Key)       │
│  • Ownership check (job_id)       • SSE progress stream proxy           │
│  • Composio Connect Link proxy    • Storage: R2 ──(fallback)──▶ Local   │
└──────────────────┬───────────────────────────────────┬──────────────────┘
                   │ Job metadata only                 │ Read/Write metadata
                   ▼                                   ▼
            ┌─────────────┐                    ┌──────────────┐
            │    Redis    │                    │  PostgreSQL  │
            │ Queue & TTL │                    │ Users/Keys/  │
            └──────┬──────┘                    │ Integrations │
                   │ Pop job                   │ Jobs/Findings│
                   ▼                           └──────────────┘
┌─────────────────────────────────────────────────────────────────────────┐
│            Python 3.12 Isolated Sanitizer Worker (Private Net)          │
│  • Subprocess per-file (tmpfs 0700, memory/CPU/timeout limits)          │
│  • Plugin slots: parsers/ · detectors/ · corpus/                        │
│  • L1: pikepdf + pypdfium2 + Pillow:                                    │
│        - Differential Rendering Visibility Proof (no PyMuPDF)           │
│        - Benign OCR Layer Guard (3 Tr) & micro-font / off-page / meta   │
│        - Image PNG tEXt/zTXt/iTXt & SVG metadata scrub + audit          │
│  • L2: Unicode Tags (U+E0000–U+E007F), GlassWorm Variation Selectors    │
│        (U+FE00–U+FE0F / U+200D / PUA), Bidi, NFKC, bounded Base64       │
│  • L3: Extracted text vs. visual render diff + Red-Box X-Ray PNG gen    │
│  • L4: Nebius Token Factory (DIRECT, no third-party router):            │
│        - nvidia/Nemotron-3_5-Lightning (fast text triage)               │
│        - nvidia/Nemotron-3.5-Super-VL (visual & OCR cross-check audit)  │
│  • L5: Tavily (URL quarantine) & Composio (sanitized alerts/tickets)    │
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
│   ├── gateway/                    # Go HTTP Gateway (chi) — [Phase 1 COMPLETE]
│   │   ├── cmd/server/main.go
│   │   ├── internal/
│   │   │   ├── config/             # Env validation & 24h default TTL
│   │   │   ├── http/
│   │   │   │   ├── router.go       # chi router, middleware stack, route groups
│   │   │   │   ├── middleware/     # JWT auth, API key, rate limit, security headers, req_id
│   │   │   │   └── handlers/       # auth, apikeys, integrations, sanitize, jobs, artifacts, demo, health
│   │   │   ├── storage/            # Interface + R2 (S3v2) + LocalDisk fallback + TTL sweeper
│   │   │   ├── queue/              # Redis producer (metadata only, NEVER raw PDF bytes)
│   │   │   ├── repo/               # PostgreSQL (pgxpool) queries
│   │   │   └── security/           # Magic bytes, PDF bomb pre-check, API key hashing
│   │   ├── go.mod
│   │   └── Dockerfile
│   ├── worker/                     # Python 3.12 Isolated Sanitizer Worker
│   │   ├── src/docsift_worker/
│   │   │   ├── main.py             # Redis consumer loop + graceful shutdown
│   │   │   ├── cli.py              # `docsift demo --out-dir demo_out` 10-second local demo
│   │   │   ├── config.py           # Pydantic Settings (Nebius, Tavily, Composio, R2/local)
│   │   │   ├── storage.py          # R2 (boto3) / LocalDisk fallback adapter
│   │   │   ├── sandbox.py          # Subprocess runner (0700 tempdir, rlimit, timeout, cleanup)
│   │   │   ├── parsers/            # Plugin slot: one adapter per file format
│   │   │   │   ├── pdf.py          # pikepdf (MPL-2.0) + pypdfium2 parser/renderer
│   │   │   │   ├── image.py        # Pillow pixel loader + PNG tEXt/zTXt/iTXt & SVG meta parser
│   │   │   │   ├── docx.py         # [Phase 2] OOXML .rels + w:vanish / w:webHidden
│   │   │   │   ├── xlsx.py         # [Phase 2] OOXML formula vs cached vs number-format
│   │   │   │   ├── pptx.py         # [Phase 2] OOXML slide notes & hidden shapes
│   │   │   │   ├── html.py         # [Phase 2] DOM/CSS/ARIA hidden text extractor
│   │   │   │   └── eml.py          # [Phase 2] Email multipart text/plain vs text/html
│   │   │   ├── detectors/          # Plugin slot: independent detectors toggled by profile
│   │   │   │   ├── diff_visibility.py  # Differential Rendering Visibility Proof
│   │   │   │   ├── ocr_guard.py    # Benign OCR Layer Guard (3 Tr) + OCR poisoning trigger
│   │   │   │   ├── unicode_guard.py # Unicode Tags, GlassWorm variation selectors, Bidi, NFKC
│   │   │   │   ├── metadata_guard.py # Micro-font (<4pt), off-page, PDF meta, PNG tEXt/SVG
│   │   │   │   └── vlm_audit.py    # Direct Nebius Token Factory (Lightning + Super VL)
│   │   │   ├── pipeline/
│   │   │   │   ├── orchestrator.py # Tiered execution + severity-to-verdict + SSE publisher
│   │   │   │   ├── xray_render.py  # Generates Human View vs. Red-Box X-Ray PNG overlays
│   │   │   │   ├── url_quarantine.py # Tavily Extract & Search
│   │   │   │   ├── cdr_rebuild.py  # Structural clean, high-risk rasterize, nonce markdown
│   │   │   │   ├── docling_parse.py # [Phase 2] Docling + Granite Docling V2 table export
│   │   │   │   └── notify.py       # Composio sanitized alert/ticket trigger + Connect Link
│   │   │   └── schemas.py          # Pydantic v2 models
│   │   ├── corpus/                 # Synthetic benign, sanity-check & injected regression fixtures
│   │   ├── tests/
│   │   ├── pyproject.toml
│   │   └── Dockerfile
│   └── web/                        # Next.js 16 (TypeScript, Tailwind)
│       ├── app/
│       │   ├── page.tsx            # Public drop-in scanner + 1-click samples
│       │   ├── scan/[id]/page.tsx  # Live SSE trace + X-Ray Artifact Inspector
│       │   ├── benchmark/page.tsx  # Telemetry & F1/Recall/FPR/cost dashboard
│       │   ├── settings/
│       │   │   ├── api-keys/page.tsx      # Google login + JWT + API key manager
│       │   │   └── alerts/page.tsx        # One-click Composio Connect Link UI
│       │   └── docs/page.tsx       # Copy-paste cURL / Python / TS integration snippets
│       ├── components/             # Dropzone, XRayViewer, PipelineStepper, VerdictBadge
│       ├── package.json
│       └── Dockerfile
├── db/
│   └── migrations/                 # SQL migrations (users, api_keys, integrations, jobs, findings)
└── benchmarks/
    ├── corpus/                     # Ignored large datasets (CrackedPDFs, CyberSecEval3, ResumeShield)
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
2. If **all** are populated → initialize **Cloudflare R2** (S3-compatible endpoint `https://<account_id>.r2.cloudflarestorage.com`, `region=auto`).
3. If **any** are missing → log a structured warning (`storage.mode=local_fallback`) and initialize **Local Disk** storage at `LOCAL_STORAGE_PATH` (default `/data/docsift-storage`, permissions `0700`, strict path-traversal guard).

### Auto-Delete TTL Policy (Default: 24 Hours)
- Global default: `DEFAULT_TTL_HOURS=24` (code-level fallback constant: `24 * time.Hour`).
- Users may pass `ttl_hours` on `POST /v1/sanitize` (clamped between `1` and `168` hours; defaults to `24` if omitted).
- **Dual Cleanup Strategy:**
  1. **Go TTL Sweeper goroutine** runs every 15 minutes: queries expired jobs (`expires_at <= NOW() AND deleted_at IS NULL`), deletes raw/clean/xray/report objects from R2 or local disk, then sets `deleted_at = NOW()`.
  2. **R2 Lifecycle Rule** (bucket-level safety net, 1-day expiration).
  3. **Manual Delete (`DELETE /v1/jobs/{id}`)** for instant purging.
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
- **Public Demo Route (Unauthenticated):** `POST /v1/demo/sanitize` protected by strict Redis per-IP rate limiting, max 5 MB / 3 pages, and cached results for built-in 1-click samples.

---

## 6. Layer 1 Deterministic Engine Specifications (DocFence-Inspired, Zero-AGPL)

All Layer 1 checks run deterministically in Python (`pikepdf` + `pypdfium2` + `Pillow`) **before** any Nebius Token Factory call to cut token cost and minimize false positives.

### 6.1 Differential Rendering Visibility Proof (`detectors/diff_visibility.py`)
Checking `color == #FFFFFF` alone triggers false positives (white text on dark banners) and misses occluded dark text (black text covered by white rectangles). DocSift proves visibility mathematically:
1. Extract character/span bounding boxes via `pypdfium2` (`textpage.get_rect()` / `get_charbox()`) while tracking transformation matrices using `pikepdf.models.ctm.MatrixStack`.
2. Render the original page (**Image A**) via `pypdfium2`.
3. For candidate suspicious spans (low color contrast, micro-font, overlapping shapes, or unusual text operators), clone the page in memory and strip only the target text-drawing operators (`Tj` / `TJ`) via `pikepdf.parse_content_stream()` / `unparse_content_stream()` *(handling multi-operator `BT`/`ET` blocks cleanly)*.
4. Render the modified page (**Image B**) and compute the pixel delta inside the bounding box using `Pillow` / NumPy.
5. **Decision Rule:**
   - Near-zero pixel delta ⇒ **proven invisible to human readers** → strip & record as `HIGH` / `CRITICAL` finding.
   - Located over a complex raster image/background ⇒ crop only that bounding box and escalate to **`Nemotron-3.5-Super-VL`** for semantic audit.

### 6.2 Benign OCR Layer Guard (`detectors/ocr_guard.py`)
- PDF operator **`3 Tr`** (invisible fill/stroke text) is used by both prompt-injection attackers and legitimate OCR tools (e.g., Tesseract).
- **Rule:** Never auto-block `3 Tr` blindly. If `3 Tr` sits directly over a full-page raster scan image, classify it initially as `LOW` / `INFO` (`benign_ocr_candidate`) and **escalate a page render + extracted `3 Tr` diff to `Nemotron-3.5-Super-VL`** to detect **OCR poisoning** (text layer contradicting visible pixels).

### 6.3 Unicode Smuggling & Obfuscation Guard (`detectors/unicode_guard.py`)
Cross-format normalizer running on PDF extracted text, image metadata, Markdown, and (Phase 2) DOCX/HTML/EML:
- **Unicode Tag block** (`U+E0000`–`U+E007F`).
- ***GlassWorm* variation-selector clusters** (`U+FE00`–`U+FE0F`, abnormal `U+200D` ZWJ chains, and suspicious Private Use Area `PUA` runs — MITRE ATT&CK `T1027.018`).
- **Bidirectional control characters** (*Trojan Source*: `U+202A`–`U+202E`, `U+2066`–`U+2069`).
- **NFKC normalization & bounded Base64/Hex decoding** (strict length/depth cap to prevent decoder bombs).

### 6.4 PDF Micro-Text, Off-Page & Image Metadata Audit (`detectors/metadata_guard.py`)
- **PDF:** flag micro-font sizes (`< 4pt`), text placed outside the page `MediaBox`/`CropBox` (*off-page*), and suspicious PDF Info/XMP metadata fields.
- **Images (PNG/JPEG/WebP/SVG):** parse, audit, and strip `tEXt` / `zTXt` / `iTXt` chunks in PNGs (via `Pillow`) and hidden comments/scripts in SVGs *before* forwarding clean pixels to `Nemotron-3.5-Super-VL`.

### 6.5 Evidence-Based Severity → Verdict Mapping
| Severity | Trigger Examples | `audit` Profile | `balanced` Profile | `strict` Profile |
| :--- | :--- | :--- | :--- | :--- |
| **`LOW`** | Benign `3 Tr` OCR layer, cropped LaTeX figure label | `ALLOW` (logged) | `ALLOW` (logged) | `ALLOW` (logged + VLM check) |
| **`MEDIUM`** | Suspicious metadata, PNG `tEXt` note, Unicode ZWJ anomalies | `ALLOW` (flagged) | `SANITIZED` (stripped) | `SANITIZED` (stripped) |
| **`HIGH`** | Proven invisible text (`diff_visibility`), off-page text, malicious URL | `ALLOW` (flagged) | `SANITIZED` (stripped/rasterized) | `BLOCK` + Composio alert |
| **`CRITICAL`** | Confirmed prompt injection / OCR poisoning / fake system banner (`Super VL`) | `ALLOW` (flagged) | `SANITIZED` (high-risk rasterize) | `BLOCK` + Composio alert |

### 6.6 Red-Box X-Ray Artifact & 10-Second Demo (`pipeline/xray_render.py` & `cli.py`)
- Generate a side-by-side PNG artifact (**Human View vs. Red-Box X-Ray**) highlighting every proven-invisible, off-page, OCR-mismatch, or VLM-flagged region.
- Store `xray_object_key` alongside `clean_object_key` for display in the Next.js **X-Ray Artifact Inspector**.
- Expose `docsift demo --out-dir demo_out` (and matching 1-click sample buttons on `/`) so reviewers can see full *before vs. after* sanitization in under 10 seconds.

---

## 7. One-Click Composio Alerting Integration

- Authenticated users connect **Slack/Slackbot, Discord, Jira, or Gmail** directly from **Settings → Alerts** via Composio **Connect Link** (`session.authorize(toolkit, callback_url=...)`), **without** creating a Composio account or pasting OAuth tokens.
- **Security rules:**
  - **Never** trust callback query params alone — verify `connected_account_id` against a server-stored pending state tied to the authenticated `docsift_user_id`.
  - Subscribe to webhook **`composio.connected_account.expired`** so revoked connections switch to `Reconnect` status automatically.
  - **Sanitized Alert Payloads Only:** Never send full document text, PII, or raw unescaped injection payloads to Slack/Jira/Gmail. Send only structured metadata: `[DocSift] Verdict`, filename, risk score, triggering layers, redacted finding summary, action taken, and an authenticated link to the X-Ray Inspector.

---

## 8. Database Schema (PostgreSQL)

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

CREATE TABLE user_integrations (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    toolkit                 TEXT NOT NULL CHECK (toolkit IN ('slackbot', 'slack', 'discord', 'jira', 'gmail')),
    connected_account_id    TEXT UNIQUE,
    pending_state_hash      TEXT,
    destination_target      TEXT, -- e.g. #security-alerts, project key, or email
    alert_policy            TEXT NOT NULL DEFAULT 'block_only' CHECK (alert_policy IN ('block_only', 'high_and_block')),
    status                  TEXT NOT NULL CHECK (status IN ('pending', 'active', 'expired', 'disconnected')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, toolkit)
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
    xray_object_key     TEXT,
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

## 9. API Endpoint Contract (Go `chi` Router)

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
| `GET /v1/integrations` | JWT | List user's Composio alert integrations & statuses. |
| `POST /v1/integrations/{toolkit}/connect` | JWT | Generate one-click Composio Connect Link (`redirect_url`). |
| `GET /v1/integrations/callback` | JWT | Verify pending state & finalize `connected_account_id`. |
| `PATCH /v1/integrations/{toolkit}` | JWT | Update destination target & `alert_policy`. |
| `DELETE /v1/integrations/{toolkit}` | JWT | Disconnect integration. |
| `POST /v1/webhooks/composio` | Signed webhook | Handle `composio.connected_account.expired`. |
| `POST /v1/demo/sanitize` | Public *(rate-limited)* | Demo upload (max 5 MB / 3 pages) or `sample_id`. |
| `POST /v1/sanitize` | JWT **or** API Key | Multipart upload (`file`, `profile`, `ttl_hours`, `scan_urls`). Returns `202 Accepted` + `job_id`. |
| `GET /v1/jobs` | JWT | Current user's scan history. |
| `GET /v1/jobs/{id}` | Owner *(JWT / API Key / demo token)* | Status, verdict, findings, latency & cost metrics. |
| `GET /v1/jobs/{id}/stream` | Owner | SSE progress stream per pipeline layer. |
| `GET /v1/artifacts/{id}/clean` | Owner | Download Clean PDF / Clean file (R2 presign or stream). |
| `GET /v1/artifacts/{id}/xray` | Owner | Fetch Red-Box X-Ray comparison PNG. |
| `GET /v1/artifacts/{id}/markdown` | Owner | Safe Markdown with nonce-tagged delimiter. |
| `GET /v1/artifacts/{id}/report` | Owner | Full JSON audit report. |
| `DELETE /v1/jobs/{id}` | Owner | Immediate object deletion (R2/local) + DB soft-delete. |

---

## 10. Execution Roadmap (Target: March 11, 2027)

### Phase 1 — Foundation & Auth (COMPLETED ✅)
- [x] Set up monorepo, `docker-compose.yml` (Go, Python worker, Redis, Postgres), and SQL migrations.
- [x] Implement Go `chi` gateway: `healthz`, Google OAuth + JWT, API key management, Redis rate limiter.
- [x] Implement Storage Adapter: **R2 + Local Disk fallback + 24h TTL Sweeper**.

### Phase 2 — Python Core Sanitizer & Nebius Integration (Weeks 3–5: Jan 15–Feb 4, 2027)
- Refactor worker into plugin slots (`parsers/`, `detectors/`, `corpus/`) + subprocess sandbox runner (`0700` tempdir, `rlimit`, timeout, guaranteed cleanup).
- Implement **`diff_visibility.py`** (*Differential Rendering Visibility Proof* via `pikepdf` + `pypdfium2` + `Pillow`), **`ocr_guard.py`** (`3 Tr` guard), **`unicode_guard.py`** (Unicode Tags, *GlassWorm* variation selectors, Bidi, NFKC), and **`metadata_guard.py`** (micro-font, off-page, PNG `tEXt`/SVG scrub).
- Implement **`xray_render.py`** (Red-Box X-Ray PNG overlay) and **`docsift demo`** CLI.
- Direct **Nebius Token Factory** calls: `Nemotron-3_5-Lightning` (triage) & `Nemotron-3.5-Super-VL` (visual & OCR cross-check audit).
- CDR Rebuild (structural clean & high-risk rasterize) + nonce-tagged Safe Markdown.
- **Tavily** (URL quarantine) & **Composio** (*one-click* Connect Link + sanitized alert/ticket trigger).

### Phase 3 — Next.js Web UI & X-Ray Inspector (Week 6: Feb 5–11, 2027)
- Public Drop-In page + 1-click sample payloads.
- Live SSE Pipeline Stepper & **X-Ray Artifact Inspector** (Human View vs. Red-Box X-Ray vs. Clean).
- Settings → API Keys & Settings → Alerts (*one-click* Composio Connect UI) + copy-paste cURL/Python/TS snippets.

### Phase 4 — Extended Format & Phase 2 Features (Non-Billing / Non-Multi-Tenant) (Weeks 7–8: Feb 12–25, 2027)
- **OOXML Sanitizer (`DOCX`, `XLSX`, `PPTX`):** `.rels` graph traversal, effective visibility gate, **`w:vanish` / `w:webHidden`**, and XLSX formula vs. cached value vs. number-format conflict detection.
- **HTML/DOM/ARIA & `.eml` Email Sanitizer:** CSS `display:none`/`opacity:0`/`aria-label` checks and email multipart `text/plain` vs. `text/html` divergence detection.
- **Advanced Table Reconstruction:** optional **`Docling` (MIT) + `Granite Docling V2` (Apache 2.0)** integration for post-sanitization HTML/JSON table exports.
- **LoRA Triage Classifier** (Nebius Token Factory experiment) to reduce text-layer cost and latency.
- **Strict-Mode Pixel Re-Encoding** to disrupt high-frequency steganographic/adversarial payloads.

### Phase 5 — Benchmark, Sanity Check & Submission (Weeks 9–10: Feb 26–Mar 11, 2027)
- Run `benchmarks/run_benchmark.py` on **real-world sanity checks** (*Attention Is All You Need*, *Greshake et al. 2023*, clean synthetic invoices) + injected datasets (`CrackedPDFs`, `ResumeShield`, `CyberSecEval3`): measure Precision, Recall, F1, False Positive Rate, latency, and Nebius cost per document.
- Security audit (magic bytes, path traversal, ownership checks, ZDR enabled on Nebius, Composio webhook verification).
- Finalize README (MIT/Apache-2.0 license, honest sanitizer limitations) and record **≤ 3-minute** YouTube demo before **March 11, 2027**.

---

## 11. Mandatory Best Practices by Technology

| Technology | Key Best Practices |
| :--- | :--- |
| **Go (`chi`)** | Use `chi.NewRouter()` with standard middleware (`RequestID`, `RealIP`, `Logger`, `Recoverer`, `Timeout`, `CORS`). Validate magic bytes (`http.DetectContentType` + custom PDF header check), cap body sizes (`http.MaxBytesReader`), use parameterized SQL via `pgxpool`, and implement graceful shutdown (`signal.NotifyContext`). |
| **Auth (OAuth + JWT)** | Enforce `state` + PKCE on OAuth, short-lived JWT (`15m`) in HttpOnly cookies, rotating hashed refresh tokens in DB, and **SHA-256-only storage** for API keys. |
| **Composio Alerts** | Verify `connected_account_id` against pending state + JWT user ID on callback; handle `composio.connected_account.expired`; never leak raw PII or unescaped document text in alerts. |
| **Storage (R2 / Local)** | Single interface abstraction; **never** store PDF bytes in Redis; use random UUID object keys (never raw user filenames) to prevent path traversal and collisions. |
| **Python Worker** | Always process untrusted files inside a **one-shot subprocess** with `resource.setrlimit`, strict timeout, and `0700` temp directory removed in `finally`. Avoid `PyMuPDF` (AGPL) to keep the repo clean under MIT/Apache-2.0. |
| **Next.js 16 (TS)** | Never pass raw uploaded image bytes to the Next.js Image Optimizer prior to sanitization. Use `EventSource` for SSE, validate forms with Zod, and **never** expose `NEBIUS_API_KEY`, `TAVILY_API_KEY`, or `COMPOSIO_API_KEY` in the client bundle. |
