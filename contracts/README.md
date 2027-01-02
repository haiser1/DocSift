# DocSift shared contracts

Source of truth for both apps: [`openapi.yaml`](openapi.yaml) (REST schemas, paths, enums, errors), [`sse-events.md`](sse-events.md) (stream events), and [`mocks/`](mocks/) (sample payloads). CI validates the OpenAPI file on every `contracts/**` change.

## How to change the contract without breaking the other side

1. Check this folder first. Never add a JSON field, route, status code, or enum value in service code that is not documented here.
2. Open a **small contracts PR first** (`contracts/...` branch) that updates `openapi.yaml` (+ `sse-events.md` for events) and matching files in `mocks/` together. Both owners must review and merge it before service code depends on it.
3. Tiny contract syncs may ride in a domain PR only if the PR title starts with `contracts:` and both owners approve; never mix unrelated FE and BE changes.
4. After merge: FE updates its Zod schemas/types/client from the contract; BE updates Go handlers and the Python worker. Existing mocks stay valid until replaced in the same contract PR.
5. Additive and backward-compatible first (new optional field); renaming or removing a field requires both owners and a note in the PR. Do not leave `openapi.yaml` and `mocks/` out of sync.
6. Required enums: `profile` `strict|balanced|audit`; `status` `queued|processing|completed|failed`; `verdict` `ALLOW|SANITIZED|BLOCK`; `severity` `low|medium|high|critical`; `layer` `L1..L6`; `toolkit` `slackbot|slack|discord|jira|gmail`.

## Frozen transport (A0)

- `POST /v1/demo/sanitize` returns `202 {"job_id","job_token"}`. REST reads send `X-Job-Token: <job_token>`; SSE uses `/v1/jobs/<job_id>/stream?token=<job_token>` (EventSource cannot set headers). Only `SHA-256(job_token)` is stored in `jobs.demo_token_hash`; the token expires with the job.
- Queue: Redis Stream `docsift:jobs`, consumer group `docsift-workers`, one metadata-only JSON entry per job (`job_id`, `storage_key`, `profile`, `mime_type`, `scan_urls`, `delete_raw_immediately`). Never raw file bytes. The gateway trims the stream to approximately the latest 10,000 entries when enqueueing; workers should still `XACK`/`XDEL` processed entries.
- Progress: Redis pub/sub `docsift:job:<job_id>:events` carries flat event payloads (an envelope is also accepted); the gateway proxies them as SSE per `sse-events.md`.
- Demo samples: the gateway embeds six sample assets at build time and writes them to storage under `samples/` at startup (`SeedDemoSamples`); catalog metadata (MIME, size, page count) is derived from the stored files.
- Persistence: worker writes the existing `jobs` row (`status`, `page_count`, `verdict`, `risk_score`, `layers_triggered`, `clean_object_key`, `xray_object_key`, `markdown_object_key`, `report_object_key`, `metrics_json`, `error_code`, `completed_at`) and `job_findings` rows via `DATABASE_URL`.
- Migrations: `0002_phase2.sql` adds `jobs.xray_object_key`, `jobs.demo_token_hash`, and `user_integrations`; `0003_markdown_object_key.sql` adds `jobs.markdown_object_key`.
