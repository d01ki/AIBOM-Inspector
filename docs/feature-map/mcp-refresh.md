# MCP refresh

## Overview

Keeps a record of MCP servers up to date from approved exports, and shows its age.

## Entry points

- `aibom mcp-refresh SOURCES --state DIR [--as-of T] [--fail-on SEV] [--fail-on-stale] [-o FILE]`
- `aibom mcp-status --state DIR [--as-of T] [--fail-on-stale] [-o FILE]`

## Source

`src/aibom/mcp_refresh.py`. The comparison is the one of `src/aibom/mcp_manifest.py`.

## Depends on

[drift](drift.md): format and comparison of MCP manifests.

## Normal paths

A change makes a new record; otherwise only `state.json` changes.

## Error paths

- One source cannot be read: last known state, exit code 0, shown as not known.
- Sources file or state unusable: 2, nothing written.

## Boundaries

- No connection, no tool call, no scheduler.
- The last success is when the server answered, never when a file was read.
- Missing is not removed. Only a complete list or a withdrawn approval removes.
- Nothing but time, server and tool is taken from an audit log.

## How to verify

`pytest tests/test_mcp_refresh.py`; the smoke check below.

## Expected results

All pass.

## Evidence

pytest output, and the JSON of the smoke check.

## Known gaps / what usually breaks

The comparison in the report must stay the same as `mcp-diff` of the two records:
`test_a_change_makes_a_record_that_gives_the_same_comparison_later`.

```json verify
{
  "id": "mcp-refresh",
  "paths": ["src/aibom/mcp_refresh.py", "src/aibom/mcp_manifest.py", "examples/mcp-refresh/**"],
  "tests": ["tests/test_mcp_refresh.py"],
  "smoke": [
    {
      "name": "the first record of the example is fresh",
      "cmd": ["{py}", "-m", "aibom.cli", "mcp-refresh", "examples/mcp-refresh/day1/mcp-sources.toml",
              "--state", "{out}/state", "--as-of", "2027-01-01T12:00:00Z", "--fail-on-stale",
              "-o", "{out}/refresh.json"],
      "expect_exit": 0,
      "expect_output": "FRESH",
      "expect_files": ["{out}/refresh.json", "{out}/state/state.json"]
    }
  ],
  "ui": [],
  "manual": ["An export from a real MCP server and the log of a real gateway."]
}
```
