# Keep the MCP record up to date

An [MCP manifest](mcp-manifest.md) is as good as the day it was written. `aibom mcp-refresh`
brings a record of all servers up to date from files that you approved, and says how old the
knowledge about each server is.

```bash
aibom mcp-refresh mcp-sources.toml --state mcp-state --fail-on high
aibom mcp-status --state mcp-state --fail-on-stale
```

It reads files only. It contacts no server, calls no tool, and has no scheduler of its own.

## Approved sources

```toml
schema_version = 1
status = "complete"          # these sources together have every server in use, or "partial"

[[sources]]
file = "tickets.json"        # below the directory of this file
servers = ["tickets"]        # what this source may speak for
max_age_hours = 24

[[audit_logs]]               # optional
file = "calls.jsonl"
```

Each `file` is an [MCP manifest](mcp-manifest.md#format) that your own job writes from the
`tools/list` answers. A server in it that is not in `servers` is reported and not recorded, and
a server has one source only. To remove a server, remove it here; an export that stops naming
it does not remove it.

Let the job state `retrieved_at` with a zone. Without it, the age is unknown.

## What is recorded

`--state` holds `state.json` and a numbered manifest for each change, such as
`0002-7d3d23cc840f.json`. A record is never rewritten, and one that was edited is refused. So the
same comparison can be made again at any time, although no source code changed:

```bash
aibom mcp-diff mcp-state/0001-73100dca3c35.json mcp-state/0002-7d3d23cc840f.json
```

| Result for a server | Meaning | Recorded |
|---|---|---|
| `updated`, `unchanged` | the whole list was read | the new list |
| `partial` | only some pages | tools are added or changed, none is removed |
| `failed` | no answer, or the file is missing, broken or has an impossible time | as before; a stated permission counts |
| `outdated` | the export is older than the record | as before |
| `not_listed` | the export does not name the server | as before |

The last four are also listed under "Not known whether these changed".

**Freshness** counts from the last time that the server gave its whole list, not from the last run:
`fresh`, `stale` (older than `max_age_hours`), `unknown` (no time), `never`. Run `mcp-status` from
another place than the refresh, as a refresh that no longer runs cannot say so.

## Audit logs

One JSON object in each line, with `time` (with a zone), `server`, and `tool` or `null`. Convert
the log of your gateway to this. Other fields are ignored, and neither kept nor shown.

What was used but is not in the record is a `REVIEW`, with the number of calls and whether it was
after or before the listing. It never fails a build: a name may differ between the log and the
record, and a tool used before the listing may be gone. A log that cannot be read is `failed`,
which is not the same as no use.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done, also if a source could not be read |
| 1 | `--fail-on`: a change since the last record at or above the severity; or `--fail-on-stale` |
| 2 | the sources file or the state is unusable; nothing was changed |

The record is updated before `--fail-on` exits, so the next run does not report the change again.
Use `mcp-diff` with the two records.

## Run it regularly

```cron
17 * * * * cd /srv/mcp && ./export-tools.sh && aibom mcp-refresh mcp-sources.toml --state mcp-state
```

`export-tools.sh` is yours: it needs the access to the servers, which AIBOM Inspector does not have.
Two runs at the same time do not damage the state, but the result of one of them can be missing
until the next run.

[An example](../examples/mcp-refresh/README.md) has two days in which a server changes and another
one does not answer.

## Limits

- The exports and logs are taken as written. Whether they come from the real server is not checked.
- Declaration, deployment, and use are not kept as separate histories, and nobody is asked for an
  approval of a changed record.
- A record may have up to 1 MiB, and a log 20 MiB. Records are not deleted automatically.
- Records have the descriptions of the tools, as the manifest does. Protect the directory alike.
