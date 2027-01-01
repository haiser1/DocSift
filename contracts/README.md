# DocSift shared contracts

B0 owns `contracts/fixtures/` and the fixture shapes. A0 freezes the backend transport, queue, persistence, and channel names below; fixture changes update `contracts/fixtures/`, `apps/web/lib/api`, and the server code in the same PR.

## Demo auth transport (frozen A0/B0)

- `POST /v1/demo/sanitize` returns `202 {"job_id":"<uuid>","job_token":"<opaque>"}`.
- REST reads send `X-Job-Token: <job_token>`; SSE uses `/v1/jobs/<job_id>/stream?token=<job_token>` because `EventSource` cannot set headers.
- The server stores only `SHA-256(job_token)` in `jobs.demo_token_hash` (unique when non-null). The token is scoped to that job and expires with `jobs.expires_at` or when the job is deleted.

## Worker queue, persistence, and progress channel (frozen A0)

- Queue: Redis Stream `docsift:jobs`, consumer group `docsift-workers`. The gateway `XADD`s one JSON entry per job; the worker claims, processes, and `XACK`s it.
- Queue payload is metadata only, never file bytes:

```json
{
  "job_id": "<uuid>",
  "storage_key": "<raw_object_key>",
  "profile": "strict|balanced|audit",
  "mime_type": "<mime type>",
  "scan_urls": [],
  "delete_raw_immediately": false
}
```

- Persistence: the worker connects to Postgres via `DATABASE_URL`.
- Result writes update the existing `jobs` row (`status`, `page_count`, `verdict`, `risk_score`, `layers_triggered`, `clean_object_key`, `xray_object_key`, `report_object_key`, `metrics_json`, `error_code`, `completed_at`) and write `job_findings` rows for the job.
- Progress events are published on Redis pub/sub channel `docsift:job:<job_id>:events`. Event payload shapes (`progress`, `finding`, `done`) follow the B0 fixtures; the gateway SSE proxy subscribes to this channel.

## Schema additions (migration 0002)

- `jobs.xray_object_key`
- `jobs.demo_token_hash` (SHA-256 hex, unique partial index)
- `user_integrations` table (Composio alert integrations per `implementation_plan.md`)

## B0 fixture status

B0 fixtures and Zod schemas are not present yet; their review remains pending.
