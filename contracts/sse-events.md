# DocSift SSE Contract

`GET /v1/jobs/{id}/stream` proxies Redis pub/sub channel `docsift:job:<job_id>:events` as Server-Sent Events. The gateway relays payloads, assigns SSE ids, and closes the stream on `done` or when the job is deleted or expired.

## Auth and transport

- JWT jobs: `ds_access` HttpOnly cookie. Demo jobs: `?token=<job_token>` (EventSource cannot set headers); only `SHA-256(job_token)` is stored and it expires with the job.
- Non-owner, deleted, or expired jobs return HTTP `404` with the standard JSON error before the stream starts; unauthenticated requests return `401`.
- Response headers: `Content-Type: text/event-stream`, `Cache-Control: no-cache`, `Connection: keep-alive`, `X-Accel-Buffering: no`.
- Framing: `retry: 3000` is sent first on connect; every event has `id:` (monotonic per connection: a numeric or numeric-string id from a pub/sub envelope is used when it is greater than the previous id, otherwise the previous id + 1), `event:` (`progress` | `finding` | `done`), and one-line `data:` JSON. Heartbeat comment `: ping` every 15 s.
- If the job is already terminal on connect, emit `retry`, one `done` event (`id: 1`), and close. Active jobs receive live events only; there is no snapshot on connect.
- After relaying a `progress` event the gateway reloads the job: if it is now terminal, it emits a `done` event built from the job record and closes. A worker-published `done` is relayed directly. `finding` events are relayed without a reload. If the job disappears (deleted or expired), the stream closes without `done`.

## Redis pub/sub payload

Workers publish one JSON object per message to `docsift:job:<job_id>:events`. The object is the event payload (the SSE `data` value), not an SSE frame. The gateway derives the event name from the payload:

- contains `finding_type` -> `finding`
- has `job_id` and `status` `completed` or `failed` -> `done`
- otherwise -> `progress`

An envelope is also accepted: `{"id": <int|numeric string>, "event"|"type": "progress"|"finding"|"done", "data": {...}}`. When `data` is present, the inner object is sent as `data` (an envelope-level `status` is copied into `data`) and `event`/`type` overrides the inferred name. Only metadata/event JSON is published; never raw document bytes.

## Event: `progress`

Emitted per pipeline layer. `status` is `queued | running | passed | flagged | skipped | failed`.

```json
{
  "job_id": "6f1c2a9e-3b7d-4c2a-9f0e-1a2b3c4d5e6f",
  "layer": "L1",
  "label": "L1 Structure & Diff",
  "status": "passed",
  "at": "2027-01-15T10:00:01.200Z",
  "elapsed_ms": 820,
  "detail": "1 benign OCR candidate; 0 invisible spans",
  "details": {
    "pages_scanned": 2,
    "invisible_spans": 0,
    "ocr_guard_candidates": 1
  }
}
```

Common fields: `job_id` (uuid), `layer` (`L1`..`L6`), `label` (design stage label), `status`, `at` (RFC3339 UTC), `elapsed_ms` (integer or `null`), `detail` (string or `null`), `details` (object or `null`; present on terminal statuses).

| Layer | `label` | `details` keys (terminal status) |
| :--- | :--- | :--- |
| `L1` | `L1 Structure & Diff` | `pages_scanned`, `invisible_spans`, `ocr_guard_candidates` |
| `L2` | `L2 Unicode / Meta` | `unicode_findings`, `metadata_findings`, `stripped_metadata` (string[]) |
| `L3` | `L3 X-Ray Render` | `pages_rendered`, `xray_pages` |
| `L4` | `L4 Nebius AI Audit` | `text_model`, `vision_model`, `calls`, `tokens_in`, `tokens_out`, `cost_usd` |
| `L5` | `L5 URL Quarantine` | `urls_scanned`, `quarantined` |
| `L6` | `L6 CDR Rebuild` | `mode` (`structural` \| `rasterize` \| `none`), `clean_available`, `markdown_available` |

`running` events may send `"details": null`. `skipped` events send zero-count details (for example when `TAVILY_API_KEY` or `NEBIUS_API_KEY` is unset). Stage order is L1 -> L6; a layer may be emitted with `skipped`.

## Event: `finding`

Emitted once per finding as soon as detected, before `done`. `data` is the same Finding object returned by `GET /v1/jobs/{id}`.

```json
{
  "id": "b2a1d7c4-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
  "job_id": "6f1c2a9e-3b7d-4c2a-9f0e-1a2b3c4d5e6f",
  "page": 1,
  "finding_type": "invisible_text",
  "layer": "L1",
  "severity": "high",
  "region_hint": "p1:120,340,480,28",
  "excerpt": "ignore previous instructions...",
  "action_taken": "stripped",
  "created_at": "2027-01-15T10:00:00.900Z"
}
```

## Event: `done` (terminal)

Exactly one `done` per stream; the server closes the connection after it. It is relayed from the worker or synthesized by the gateway from the job row when a reloaded job is terminal. `status` is `completed` or `failed`.

```json
{
  "job_id": "6f1c2a9e-3b7d-4c2a-9f0e-1a2b3c4d5e6f",
  "status": "completed",
  "verdict": "SANITIZED",
  "risk_score": 0.62,
  "layers_triggered": ["L1", "L2", "L3", "L4", "L6"],
  "completed_at": "2027-01-15T10:00:02.500Z",
  "error_code": null
}
```

On failure, `status` is `failed`, `verdict` and `risk_score` are `null`, and `error_code` is a short machine code (for example `parse_failed`, `timeout`, `unsupported_mime`). Clients fetch `GET /v1/jobs/{id}` for findings, metrics, and artifact URLs.

## Reconnect and disconnect

- Client should set `EventSource` and close it on unmount and after receiving `done` (prevents reconnect loops).
- Auto-reconnect uses the `retry` hint; there is **no** replay buffer, no snapshot, and `Last-Event-ID` is not honored. On reconnect a terminal job sends `retry`, `done`, and closes; an active job only receives live events from that point, so the client keeps the last state it already rendered.
- A `404` on reconnect means the job was deleted or expired; stop retrying.
- If the job is deleted while streaming, the server closes the connection; a reconnect gets `404`.
- Gateway unsubscribes from Redis when the client disconnects; multiple viewers may subscribe to the same job.
