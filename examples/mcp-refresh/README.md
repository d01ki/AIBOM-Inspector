# Two days of MCP servers

`day1` and `day2` are what an export job could have left on two days. The code of the agents is
the same on both.

```bash
aibom mcp-refresh examples/mcp-refresh/day1/mcp-sources.toml --state mcp-state --as-of 2027-01-01T12:00:00Z
```

```bash
aibom mcp-refresh examples/mcp-refresh/day2/mcp-sources.toml --state mcp-state --as-of 2027-01-02T12:00:00Z --fail-on high
```

| Day | Result | Exit code |
|---|---|---|
| 1 | first record; both servers are fresh | 0 |
| 2 | `tickets` changed, `wiki` did not answer and is stale; two uses that are not in the record | 1 |

The same comparison again:

```bash
aibom mcp-diff mcp-state/0001-*.json mcp-state/0002-*.json
```

See [mcp-refresh.md](../../docs/mcp-refresh.md).
