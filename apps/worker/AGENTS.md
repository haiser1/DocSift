# apps/worker/AGENTS.md

Python sanitizer worker rules. Read root `/AGENTS.md` first; root rules win on conflict.

## Status and layout

- Phase 1 placeholder lives in `apps/worker/app/` (`main.py`, `config.py`) and only checks Redis. Do not treat it as the pipeline.
- Target layout per `implementation_plan.md`: `src/docsift_worker/` with `main.py`, `config.py`, `storage.py`, `sandbox.py`, `schemas.py`, `parsers/`, `detectors/`, `pipeline/`, plus `corpus/` fixtures and `tests/`. New pipeline code follows this layout; stay inside `apps/worker/`.
- Python 3.12, `uv`, strict typing (`from __future__ import annotations`), Pydantic v2 models for every job/finding/report/SSE payload. Schemas must match `contracts/openapi.yaml` and `contracts/mocks/`.

## Sandbox for untrusted files

- Parse/render untrusted files in a one-shot subprocess per file; never in the long-lived consumer process.
- Create a fresh temp dir `0700`, apply `resource.setrlimit` (memory, CPU, file size, open files), enforce a wall-clock timeout, kill the process group on timeout, and remove the temp dir in `finally`. Mark failed jobs `failed` with `error_code`; never crash the consumer.
- Enforce caps before parsing: file size, page count, pixel dimensions, decompressed/XML/zip bomb limits, bounded Base64/Hex decode depth.

## Parsers and Layer 1 guards (DocFence-inspired, zero-AGPL)

- Allowed libraries: `pikepdf` (MPL-2.0), `pypdfium2`, `Pillow` (+ NumPy if needed). Never add/import `PyMuPDF` (`fitz`) or any AGPL dependency; check lockfile diffs.
- PDFs: `pikepdf` for structure/content streams/metadata, `pypdfium2` for text boxes/rendering; images: `Pillow`. Audit and strip PNG `tEXt`/`zTXt`/`iTXt` and SVG metadata/comments/scripts before any VLM call.
- `detectors/diff_visibility.py`: Differential Rendering Visibility Proof — render Image A, strip only target `Tj`/`TJ` operators via `pikepdf.parse_content_stream()`/`unparse_content_stream()` (handle multi-operator `BT`/`ET`), render Image B, diff pixels inside char/span boxes. Near-zero delta => proven invisible (`high`/`critical`); over raster/complex background => crop and escalate to Super VL.
- `detectors/ocr_guard.py`: never blind-block `3 Tr`. If `3 Tr` sits over a full-page raster scan, classify `low` `benign_ocr_candidate` and escalate render + extracted text diff to Super VL for OCR-poisoning cross-check.
- `detectors/unicode_guard.py`: Unicode Tags `U+E0000–U+E007F`, GlassWorm variation selectors `U+FE00–U+FE0F`, abnormal `U+200D` ZWJ chains, PUA runs, bidi controls `U+202A–U+202E` / `U+2066–U+2069`, NFKC, bounded Base64/Hex.
- `detectors/metadata_guard.py`: micro-font `<4pt`, off-page text vs `MediaBox`/`CropBox`, suspicious PDF Info/XMP fields, PNG text chunks/SVG metadata.
- Phase 2 parsers when scheduled: OOXML `.rels` + `w:vanish`/`w:webHidden`, XLSX formula/cached/number-format conflicts, HTML/DOM/ARIA hidden text, `.eml` multipart divergence. Safe zip/XML parsing (zip-slip, XXE, bomb limits).

## Pipeline, Nebius, outputs

- Tiered: deterministic L1–L3 first, then L4 Nebius, L5 Tavily, L6 CDR. Severity -> verdict follows `implementation_plan.md` §6.5 per profile (`audit|balanced|strict`); never invent severities/enums.
- Nebius Token Factory: call `https://api.tokenfactory.nebius.com/v1/` directly with the OpenAI-compatible SDK and `NEBIUS_API_KEY`; no third-party routers/proxies. Use `NEBIUS_TEXT_MODEL` (`nvidia/Nemotron-3_5-Lightning`) for text triage and `NEBIUS_VISION_MODEL` (`nvidia/Nemotron-3.5-Super-VL`) for visual/OCR audit. Explicit timeouts/retries; validate structured findings with Pydantic; track tokens/cost; return `skipped` when the key is unset; never log secrets.
- Tavily (`TAVILY_API_KEY`): URL quarantine only with caps/timeouts; never fetch URLs directly. Composio: sanitized alert payloads only, never document text/PII/raw payloads.
- Outputs: clean artifact (structural clean or rasterize/rebuild), Red-Box X-Ray PNG, Safe Markdown wrapped in random per-request `<UNTRUSTED_DOCUMENT nonce="...">` with XML escaping, JSON report.
- Persist jobs/findings per `contracts/README.md`; publish `progress`/`finding`/`done` on Redis pub/sub `docsift:job:<job_id>:events` per `contracts/sse-events.md`; queue payload metadata only, never file bytes. `delete_raw_immediately` (strict) removes the raw object after processing. Object keys come from the gateway (UUID-based); worker uses the storage interface.

## Commands

- `cd apps/worker && uv run --extra dev pytest -q` (or `make worker-test` from root).
- `cd apps/worker && uvx ruff check .`.
- Tests must not need network or real API keys: mock Nebius/Tavily/Composio/R2 and cover cleanup, limits, and skip paths.
- Future tests live in `apps/worker/tests/`; run commands from `apps/worker/` so `pyproject.toml` and its dev extra resolve.
