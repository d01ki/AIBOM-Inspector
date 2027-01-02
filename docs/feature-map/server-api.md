# HTTP API

## Overview

A FastAPI app (`aibom serve`, the Docker image, render.com) that shallow-clones
a public repository URL into a temporary directory, runs the same pipeline as
the CLI, and returns JSON or HTML. It also serves the web UI from `/`.

## Entry points

`GET /api/health`; `POST /api/scan`, `/api/scan/stream`, `/api/demo`, `/api/agent-drift/demo`,
`/api/report`, `/api/demo/report`, `/api/diff`, `/api/diff/demo`,
`/api/sarif`, `/api/demo/sarif`; `GET /api/results/{result_id}/report` and
`/sarif`, which export a scan's kept result (the `result_id` in every scan
payload; kept in memory for `AIBOM_RESULT_TTL_SECONDS`, default 900, at most
`AIBOM_RESULT_CACHE_SIZE`, default 16) without cloning again. An unknown or
expired id is a 404 and the UI falls back to `POST /api/report|sarif`.
`GET /api/results/{result_id}/affected?start=…` and `GET /api/demo/affected` search the
kept scan for what uses a component; an unknown start is a 400.

## Source

`src/aibom/server/app.py`, `src/aibom/server/clone.py`, `src/aibom/server/__init__.py`.

## Depends on

Scan pipeline, Exports, Drift, Agent security. `git` is needed for real clones.

## Normal paths

A valid GitHub URL is cloned shallowly, scanned, and cleaned up. A demo
endpoint works with no network. `/api/scan/stream` runs the same scan in a
worker thread and streams NDJSON: `{"stage": id}` as each step starts (`clone`,
`collect`, `lockfiles`, `link`, `resolve`, `risk`, `vulns`, `agents`,
`report`; skipped steps are not sent), then `{"result": payload}`. When the
client disconnects, the worker stops at the next stage boundary.

## Error paths

A non-HTTPS or non-allowlisted URL, an SSRF-style host, a missing ref, or a
clone timeout returns 4xx with an actionable message. Clone errors never leak
the temp path. On the stream, a bad URL is still a plain 400 before streaming;
a clone failure after streaming started is an `{"error", "status"}` line.

## Boundaries

`min_confidence` is limited to 0–1. CORS is off unless `AIBOM_CORS_ORIGINS`
lists origins (comma-separated): the bundled UI is same-origin, and `*` must
be set on purpose because it lets any website use the server as its scanner.

At most `AIBOM_MAX_CONCURRENT_SCANS` (default 4) clone-and-scan requests run
at once, shared by `/api/scan`, `/api/scan/stream`, `/api/report`,
`/api/sarif` and `/api/diff`; one over the cap gets 503 with `Retry-After`
immediately. A streamed scan holds its slot until its worker ends, including
after a disconnect. Demo endpoints are not capped (no clone); their
results are deterministic and computed once per process, so repeating a
demo request cannot keep the server's CPU busy.

Each client is also limited: at most `AIBOM_MAX_SCANS_PER_CLIENT` (default
2) of those analyses at once and `AIBOM_SCANS_PER_MINUTE` (default 6) started
in any 60 seconds; over either is 429 with `Retry-After` (`0` turns a limit
off). The client is the socket peer, or, with `AIBOM_TRUSTED_PROXY_HOPS=N`,
the address the last N proxies appended to `X-Forwarded-For` (1 behind a
single reverse proxy or load balancer). Request bodies over
`AIBOM_MAX_BODY_BYTES` (default 65536) are refused with 413 before parsing, and
`repo_url` / refs are capped at 2048 / 256 characters (422).

While git runs, the clone directory (`.git` included) is measured about once
a second and git is killed past `AIBOM_MAX_CLONE_DISK_MB` (default twice
`AIBOM_MAX_CLONE_MB`) or `AIBOM_MAX_CLONE_FILES`, so a huge repository cannot
fill the disk before the post-checkout size check runs.

Every response carries `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
`Strict-Transport-Security`, `Cross-Origin-Opener-Policy: same-origin` and a
`Permissions-Policy`; HTML (the UI and `/api/report`) also gets a
Content-Security-Policy with `script-src 'self'`, so an escaping bug cannot
run an injected inline handler. Everything outside `/api/` is served with
`Cache-Control: no-cache`, so a deploy never pairs a new page with a cached
older script.

## How to verify

| Check | Proves |
|---|---|
| `pytest tests/test_server.py tests/test_clone.py` | every route with a fake cloner, plus URL validation and clone limits |
| `python scripts/verify_ui.py` (uses the real app over HTTP) | the app serves the UI and `/api/scan` through uvicorn |
| live clone of a public repo | **Manual**: needs network |

## Expected results

All route tests pass. A live clone is NOT RUN unless a human ran it.

## Evidence

pytest output, and the UI run's JSON (the scan went through the real HTTP
stack).

## Known gaps / what usually breaks

Client limits count only analyses that got a server slot (a 503 is
refunded). Raising `AIBOM_TRUSTED_PROXY_HOPS` above the real number of
proxies lets a client choose its own key with a forged `X-Forwarded-For`;
`tests/test_limits.py` pins which entry is believed.

Changing a response key breaks the UI silently. Run the Web UI checks with any
API change. A new scan stage must be added to `STAGES` in `web/app.js`; `tests/test_web_ui.py`
compares the two lists.
The browser check intercepts both `/api/scan` and `/api/scan/stream` to keep
the run offline: a new scan route needs the same interception. A new endpoint
that clones must take a scan slot (`slots.held()`); the cap test in
`tests/test_server.py` lists the routes it expects to be capped.

```json verify
{
  "id": "server-api",
  "paths": [
    "src/aibom/server/**"
  ],
  "tests": [
    "tests/test_server.py",
    "tests/test_clone.py",
    "tests/test_limits.py",
    "tests/test_results.py"
  ],
  "smoke": [],
  "ui": ["vulnerable-ai-app"],
  "manual": [
    "Live `POST /api/scan` with a real public GitHub URL (network, git clone)."
  ]
}
```
