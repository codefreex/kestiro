# Kestiro local API (v1)

The REST API that `kestiro ui` serves from the Go binary for the local console (`cli/web/console`).
The machine-readable contract is [`local-api.openapi.yaml`](./local-api.openapi.yaml) (OpenAPI 3.1).
This page explains the parts a schema cannot: auth, errors, paging, the event stream, the
automation levels, and how each resource maps to the Go types in `cli/pkg`.

The console was written against this contract before the Go side existed. The console's
`src/api/types.ts` is a hand-written copy of the schemas; keep the two in step (see "Changing the
contract" at the end).

## 1. Serving

| Item | Rule |
| --- | --- |
| Address | `http://127.0.0.1:<port>`; default port 7420, the next free one if taken. Never bind `0.0.0.0`. |
| Console | The built console (`cli/web/console/dist`) is embedded with `embed.FS` and served at `/`. Any path that is not `/api/...` and not a file in `dist` returns `index.html` (single-page app fallback). |
| Base path | `index.html` carries `<base href="/" />`. If the console is ever served under a prefix, rewrite that tag; the router reads its basename from it. Assets are built with relative URLs (`./assets/...`). |
| API | `/api/v1/...`, JSON, snake_case, RFC 3339 UTC timestamps. |
| Host check | Refuse requests whose `Host` is not `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>` (DNS-rebinding defence). |
| Origin check | Writes with an `Origin` header that is not the console's own origin get 403. |
| Write header | Every `POST`, `PUT`, `PATCH`, `DELETE` needs `X-Kestiro-Request: 1` (else 403, code `missing_request_header`). |
| Session | Every `/api/v1` route except `POST /auth/session` needs the cookie `kestiro_session_<port>` and the header `X-Kestiro-Session` (see Auth). |
| Audit | Every write is written to the audit log with the actor and the request id. |
| Caching | `Cache-Control: no-store` on every `/api` response. Hashed files under `/assets/` get `immutable`; `index.html`, `sw.js` and `manifest.webmanifest` get `no-cache`. |
| Request id | Every response carries `X-Request-Id`; problem documents repeat it as `request_id`. |

## 2. Auth

The console is local, but other software on the machine (and web pages in the browser) must not be
able to drive it.

1. `kestiro ui` creates a random one-time token (32 bytes, base64url), valid for 10 minutes, and
   prints `http://127.0.0.1:<port>/auth#token=<token>` (and opens it unless `--no-open`).
2. The token is in the URL **fragment**, so the browser never sends it to the server, to logs or
   in a `Referer`. The console's `/auth` route reads it, removes it from the address bar, and calls
   `POST /api/v1/auth/session {"token": "..."}`.
3. The server checks the token (constant time), burns it, and answers `204` with two halves of
   one session:
   - the cookie `kestiro_session_<port>=<opaque>; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200`
     (for example `kestiro_session_7420`). The name carries the port, so two consoles on one
     computer do not replace each other's session;
   - the response header `X-Kestiro-Session: <secret>` (32 random bytes, base64url). The console
     keeps the secret in its own page storage and sends it back as the `X-Kestiro-Session` header on
     every API request.
4. Every `/api/v1` route except `POST /auth/session` needs the cookie **and** the matching
   `X-Kestiro-Session` header. Without either: `401` problem with code `unauthorized`. The console
   then shows "Open the link from kestiro ui" with the command, and nothing else. The one
   exception is `GET /api/v1/events/stream`, which the browser opens with `EventSource` (it cannot
   add headers): it takes the cookie alone and only reads.

Why two halves: browsers send cookies for `127.0.0.1` to every port, so another program listening
on `127.0.0.1` would receive the session cookie. It never sees the secret, because page storage is
kept per origin, and an origin includes the port. The server keeps only SHA-256 digests of the
cookie value and of the secret and compares them in constant time. Signing out
(`DELETE /auth/session`) ends both.

There is one local user, who holds the Owner role. `403` (code `forbidden`) is still part of the
contract because Cloud-linked installs can map roles; the console shows a "no permission" state for it.

## 3. Errors

Every error is an RFC 9457 problem document, `Content-Type: application/problem+json`, the Go
type `core.Problem` plus two optional fields:

```json
{
  "type": "https://kestiro.io/problems/budget_exceeded",
  "title": "This would go over today's budget",
  "status": 402,
  "detail": "The scan needs about $1.40 and $0.60 is left today. Raise the daily cap in Settings or try tomorrow.",
  "code": "budget_exceeded",
  "request_id": "req_7f2c91",
  "errors": [{ "field": "budget_usd", "message": "Must be 0 or more." }]
}
```

`title` and `detail` are shown to people as they are, so they follow the customer-word rules
(`docs/analysis/prd-gap-analysis.md` section 7): plain words, no internal names, no requirement ids,
no stack traces, no secrets.

| Status | `code` values | Console behaviour |
| --- | --- | --- |
| 400 | `bad_request` | Error state with `detail`. |
| 401 | `unauthorized` | Full-screen "Open the link from kestiro ui". |
| 402 | `budget_exceeded` | Inline error with a link to Settings, Budgets. |
| 403 | `forbidden`, `missing_request_header` | No-permission state. |
| 404 | `not_found` | Not-found state for that object. |
| 409 | `conflict`, `version_mismatch`, `already_decided`, `expired`, `plan_changed` | Inline error, refetch. |
| 422 | `invalid`, `above_maximum`, `reason_required` | Field errors from `errors`. |
| 429 | `rate_limited` | Retry after `Retry-After`. |
| 503 | `engine_unavailable` | Says which engine is missing and how to get it (`detail`). |
| 5xx | `internal` | Error state with the request id. |

The console treats "no answer at all" (connection refused, or a 502/503/504 without a problem body)
as **Kestiro is not running**, not as an error.

## 4. Lists and paging

Cursor pagination everywhere: `GET /findings?cursor=<opaque>&limit=50`. `limit` is 1 to 200,
default 50. The response is

```json
{ "items": [ ... ], "next_cursor": "eyJzIjoxMjB9", "total": 412 }
```

`next_cursor` is `null` on the last page. `total` is optional (present when cheap). Cursors are
opaque base64url; they encode the sort key and the last id, so pages stay stable while new items
arrive. Repeated query parameters are OR (`severity=critical&severity=high`); different parameters
are AND.

## 5. Event stream

`GET /api/v1/events/stream` is server-sent events (`text/event-stream`).

```
retry: 3000

id: 01JFQ9V3T0Q6M3W7T2B5Z9X4KD
data: {"id":"01JFQ9V3T0Q6M3W7T2B5Z9X4KD","ts":"2026-12-20T10:12:03Z","source":"guard","kind":"guard.blocked","actor_kind":"agent","agent_id":"agt_3f","title":"Guard blocked billing-bot from deleting 1,204 rows","subject":{"type":"guard_session","id":"ses_91","label":"billing-bot session"}}

: ping
```

- Each message is one `RuntimeEvent` with no `event:` line (it arrives on `onmessage`).
- Ids are monotonic (ULIDs). On reconnect the browser sends `Last-Event-ID` (a fresh
  `EventSource`, which cannot set headers, sends `?last_event_id=` instead); the server replays
  what was missed (up to 1000 events or 24 hours). Beyond that it sends one event with kind
  `stream.gap` and the console refetches its lists.
- A `: ping` comment every 15 s keeps proxies from closing the connection.
- Kinds the console reacts to: `guard.kill_switch` and `guard.resumed` (refetch kill state and
  status), `guard.approval_requested` and `approval.decided` (approvals), `finding.*` and `scan.*`
  (findings, scans, status), `fix.*`, `recovery.*`, `asset.changed`, `status.changed`.
- `GET /events` returns the same objects for history, newest first, with the same filters.

## 6. Resources

| Area | Endpoints | Go source of truth |
| --- | --- | --- |
| Status | `GET /status` | `core.Version`, router config, sandbox probe, store counts |
| Projects | `GET/POST /projects`, `GET /projects/{id}` | `pkg/store` projects |
| Scans | `POST /projects/{id}/scans`, `POST /projects/{id}/scans/plan`, `GET /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`, `POST /scans/{id}/verify` (reproduce its critical and high findings, or continue) | scan engine, `budget` price table |
| Findings | `GET /findings`, `GET/PATCH /findings/{id}`, `POST /findings/{id}/verify`, `POST /findings/bulk`, `POST /findings/bulk/undo`, `GET/POST /findings/views`, `DELETE /findings/views/{id}` | `core.Finding`, `findings.Finding`, `findings.Event`, `findings.Acceptance` |
| Fixes | `POST /findings/{id}/fix`, `GET /fixes`, `GET /fixes/{id}`, `GET .../candidates/{n}/diff`, `GET .../candidates/{n}/tests`, `POST /fixes/{id}/pull-request` | fix engine |
| Guard | `GET /guard/agents[/{id}]`, `PATCH /guard/agents/{id}` (mode), `GET /guard/policies`, `GET/PUT /guard/policies/{id}`, `POST /guard/policies/{id}/sign`, `POST /guard/policies/lint`, `GET /guard/sessions[/{id}]`, `GET /guard/sessions/{id}/calls`, `POST /guard/sessions/{id}/replay`, `GET/POST /guard/kill`, `GET /guard/kill/history`, `POST /guard/resume` | guard engine (PRD 08 part A) |
| Approvals | `GET /approvals`, `GET /approvals/{id}`, `POST /approvals/{id}/decide` | approvals (PRD 06 `approval`) |
| Recovery | `GET /recovery/sources`, `POST /recovery/sources/{id}/check`, `GET /recovery/sessions`, `GET/POST /recoveries`, `GET /recoveries/{id}`, `GET /recoveries/{id}/preview`, `POST /recoveries/{id}/apply`, `/undo`, `/verify` | rewind engine (PRD 08 part B) |
| Events | `GET /events`, `GET /events/stream` | event bus |
| Runtime monitoring | `GET /runtime/block-rules`, `POST /runtime/block-rules/{id}/remove` | shield engine: temporary block rules (internal "virtual patch") |
| Assets | `GET/POST /assets`, `GET/DELETE /assets/{id}`, `POST /assets/{id}/verify` | `assets.Asset`, `assets.VerifyResult` |
| Reports | `GET/POST /reports`, `GET /reports/{id}`, `GET /reports/{id}/download` | `pkg/report` |
| Evidence | `POST /evidence/verify` | `evidence.Report` |
| Settings | `GET/PUT /settings/models`, `POST /settings/models/test`, `PUT /settings/models/providers/{provider}/key` (person only; stores the key in the keychain, never returns it), `GET/PUT /settings/budget`, `GET /settings/automation`, `PUT /settings/automation/{env}`, `PUT /settings/automation/{env}/maximum`, `GET/PUT /settings/notifications`, `POST /settings/notifications/test`, `GET/PUT /settings/preferences` | `router/config.Config` (model, budget, notify), `budget.WindowStatus`, `budget.Usage` |
| Coverage | `GET /coverage`, `GET /coverage/controls`, `GET /coverage/playbooks`, `POST /coverage/playbooks/{id}/simulate` | PRD 06 `control`, `playbook` |
| Incidents | `GET /incidents[/{id}]`, `GET /incidents/{id}/timeline`, `GET /incidents/{id}/deadlines`, `GET /incidents/{id}/deadlines/{d}/draft`, `POST /incidents/{id}/deadlines/{d}/filed` | PRD 06 `incident`, `regulatory_clock`; `incident.Clock`, `incident.Draft` |
| Jobs | `GET /jobs/{id}` | job runner |

Go mapping notes:

- **Findings.** `FindingSummary` is `findings.Finding` minus the long fields: `uid`, `id` (display
  id, now `KST-<seq>`; the struct comment in `core.Finding` still says `EP-12`), `seq`,
  `project_id`, `kind`, `rule_id`, `cwe`, `title`, `severity`, `label`, `status`, `confidence`,
  `context_score`, `location`, `first_seen`, `last_seen`, `updated_at`. `FindingDetail` adds
  `description`, `remediation`, `references`, `cvss_vector`, `context` (`ContextFactors`),
  `data_flow` (the scanner's ordered steps, which the store currently keeps only as
  `data_flow_hash`, so the store must also keep the steps), `proof`, `evidence` (the
  `evidence.Report` of `evidence_ref`, re-checked when the detail is read), `acceptance`, and
  `history` (`findings.Event`). `PATCH` maps to the store's status change and enforces the
  acceptance rules already in `findings`.
- **Statuses.** `core.FindingStatus` is `open | fixing | fixed | accepted | not_reproduced`; the
  API uses those values. "False positive" is never a value.
- **Proof labels.** `verified | likely | lead`; the console shows Confirmed (proof attached),
  Likely, Unconfirmed. A finding becomes `verified` only through `POST /findings/{id}/verify`
  producing a valid signed proof, never through `PATCH`.
- **Assets.** `Asset` is `assets.Asset` with `token` replaced by `proof_record`
  (`Asset.ProofRecord()`), plus `status` (`Asset.StatusAt(now, machineID)`) and `expires_at`
  (`Asset.ExpiresAt()`). `MachineID` stays internal.
- **Evidence.** `evidence.Report.Result` is an int; the API sends `valid | invalid | inconclusive`
  (`Result.String()`), and flattens the statement predicate into `tool`, `tool_version`,
  `commit`, `kind`, `signed_at`, plus per-subject `ok`.
- **Budget.** `BudgetLimits` is `config.Budget` (`per_command_usd`, `per_day_usd`,
  `per_month_usd`, `alert_at`); `windows` is `[]budget.WindowStatus`, `usage` is
  `[]budget.Usage` for the current month.
- **Models.** Model references are `provider:model`, as in `kestiro models set`. Keys are never
  sent to or from the console: `ProviderInfo.key_configured` says whether one is stored.
- **Problem.** `core.Problem` needs two optional fields added: `request_id` and `errors`.
- **Accepting a risk.** `accepted` needs `reason`, `approver` and `expires_at` at most 90 days
  ahead: that is `findings.MaxAcceptance` in the store. The console's date picker stops at 90 days
  too; the server is the one that enforces it.
- **Bulk status changes.** `POST /findings/bulk` applies the `PATCH` rules to each `uid` and
  reports each result. It returns an `undo_token` valid for 60 seconds; `POST /findings/bulk/undo`
  restores every changed finding exactly (status and acceptance details) and writes `status`
  events with the reason "Undo". The console offers Undo for 10 seconds (the toast's undo window).
  `bulk` and `views` are literal path segments and never finding ids (Go 1.22 mux gives literal
  segments precedence over `{finding_id}`).
- **Saved views.** Stored per person in the local store. `query` is the console's filter text
  (`severity:critical proof:confirmed status:open file~src/api`), kept opaque by the server.
  Built-in views (`builtin: true`) come first and cannot be deleted.
- **Scan cost plan.** `POST /projects/{id}/scans/plan` takes the same body as starting a scan,
  counts files per kind and prices the model-backed kinds with the default model's price table.
  It changes nothing and calls no model. When the price is unknown, `price_known` is false and no
  estimate is sent; the console then says it cannot estimate rather than showing a number.
  `Scan.steps` reports progress per kind while the scan runs.
- **Tests before and after.** `TestRun.baseline` is the same test command on the code before the
  candidate's change, and `cases[].baseline_status` is each test's result there. Both are absent
  when the baseline was not run.
- **Asset proof.** `dns_names` lists where `assets.checkDNS` looks for the TXT record (the host,
  then `_kestiro-verify.<host>`), and `verify_file_url` is the URL it fetches for the file
  method (`https://<host>/.well-known/kestiro-verify.txt`). The console shows these values; it
  does not build them itself.
- **Deadlines.** `Deadline` carries `recipient`, `legal_reference`, `content` and `note` from
  `incident.Clock`. `GET .../draft` returns `incident.Draft` as markdown for a person to review
  and file. Kestiro never files; `POST .../filed` records the receipt (`reference`) and who filed
  it (`by`, as `kestiro incident file --by`).

## 7. Automation levels

The API uses the integer level (internal L0 to L4). People only ever see the names:

| Level | Customer name | Meaning |
| --- | --- | --- |
| 0 | Watch only | Kestiro records and reports. It changes nothing and proposes nothing. |
| 1 | Suggest | Kestiro proposes fixes and actions; a person carries them out. |
| 2 | Ask first | Kestiro prepares the change and waits for an approval before acting. |
| 3 | Act and tell me | Kestiro acts on its own and tells you; undo stays available. |
| 4 | Fully automatic | Kestiro acts without telling you each time; everything is logged and undoable. |

Default maximum per environment: lab 4, staging 3, production 2 (Ask first). Raising a maximum
(`PUT /settings/automation/{env}/maximum`) needs the Owner role and a reason of at least 10
characters; production above 2 is the ADR 0001 D40 case and is enforced on the server, not just in
the console. Setting a level above the maximum returns 422 `above_maximum`. The six human gates of
PRD 16 apply at every level, and approvals that time out are denied.

## 8. Kill switch

- `POST /guard/kill {"scope":"global"}` stops every agent. `team` and `agent` scopes need `target`.
- It must answer within one second; `ms` reports how long it took for every agent in scope to
  refuse calls, `stopped` how many agents it stopped.
- It is idempotent and works on every plan and in every billing state.
- `POST /guard/resume` needs `reason` (at least 4 characters), which goes to the audit log.
- `GET /guard/kill` and `status.kill` give the current state; `guard.kill_switch` and
  `guard.resumed` events announce changes to every open console.
- When Kestiro itself is not running, the console shows the terminal command
  `kestiro guard kill --all` instead.
- `GET /guard/kill/history` lists past stops of every scope from the audit log (who, when, how,
  how many agents, how fast, and the resume with its reason). The Stop agents page shows it.

## 8.1 Agent mode, policy signing and block rules

- `PATCH /guard/agents/{id} {"mode":"monitor"|"enforce","reason":"..."}` switches one agent.
  Enforce needs a signed policy for that agent (409 `policy_not_signed`); monitor is always allowed.
- `POST /guard/policies/{id}/sign {"version":N}` signs the saved version with this machine's
  signing key. A policy that is not signed runs in monitor mode only (`effective_mode`). Stale
  versions get 409 `version_mismatch`; lint errors get 422 with the issues in `errors`.
- `GET /runtime/block-rules?state=active|ended|all` lists temporary block rules (shown as
  "Temporary block rule"); `POST /runtime/block-rules/{id}/remove {"reason":"..."}` ends one early.

## 9. Changing the contract

1. Edit `local-api.openapi.yaml` and this page together.
2. Update `cli/web/console/src/api/types.ts` (same names, same fields) and the hook in
   `cli/web/console/src/api/hooks/`.
3. Run `pnpm --filter @kestiro/console typecheck test`.
4. Additive changes (new optional fields, new endpoints) keep `/api/v1`. Removing or renaming a
   field, or changing its meaning, needs `/api/v2`.
