# MCP manifest

A repository that uses a remote MCP server holds only its address. When the server
adds a tool or rewrites a description, no code changes. `aibom-mcp.json` records what
the server answered and what the client permits, so that two records can be compared.

AIBOM Inspector reads this file only. It contacts no server, calls no tool, and does
not fetch the manifest: an administrator, or a job with access to the servers, writes
it.

## Compare

```bash
# two records
aibom mcp-diff before/aibom-mcp.json after/aibom-mcp.json --fail-on high

# two revisions that each contain the file, next to everything else in the diff
aibom diff ./baseline ./candidate --mcp-manifest aibom-mcp.json --fail-on high
```

Try it with the bundled example; `app/agent.py` is the same in each directory:

```bash
aibom mcp-diff examples/mcp-manifest/baseline/aibom-mcp.json examples/mcp-manifest/candidate/aibom-mcp.json
```

| Revision | Difference to `baseline` | Result |
|---|---|---|
| `candidate` | a description, an input, a hint and a permission | changed; exit code 1 with `--fail-on high` |
| `unavailable` | the server did not answer | review required, no tool "removed"; exit code 0 |
| `reordered` | other order of keys, tools and choices | no change |

The result of `mcp-diff -o` is the same object that `diff -o` stores under `mcp`. The
Compare view shows it under "MCP servers" when a revision has `aibom-mcp.json` in its
root.

To keep a record up to date regularly, see [mcp-refresh.md](mcp-refresh.md).

## Format

```json
{
  "schema_version": 1,
  "status": "complete",
  "servers": [
    {
      "name": "tickets",
      "version": "2.3.0",
      "status": "complete",
      "retrieved_at": "2027-01-01T09:00:00Z",
      "permissions": {"default": "ask", "tools": {"search_tickets": "allow"}},
      "tools": [
        {
          "name": "search_tickets",
          "description": "Find tickets by text.",
          "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
          "annotations": {"readOnlyHint": true}
        }
      ]
    }
  ]
}
```

- `tools` is the `tools` array of the `tools/list` answer, unchanged. Fields that this
  version does not know are compared as "other fields".
- `status` is required, for the file and for each server:

  | Where | Value | Meaning |
  |---|---|---|
  | file | `complete` | `servers` names every server in use |
  | file | `partial` | there may be others |
  | server | `complete` | `tools` is the whole list, over all pages |
  | server | `partial` | some pages are missing |
  | server | `failed` | the server did not answer; there is no `tools` |

  A list with a `nextCursor` counts as `partial`.
- `permissions` is the setting of the client: `deny`, `ask` (a person confirms) or
  `allow`. A tool without a setting has the `default`; without that, it is not known.
- `instructions`, `version` and `retrieved_at` are optional. The time is not compared.

Other keys are refused, and so are keys that look like a credential. Do not put
addresses, headers or environment variables in this file. It may have up to 1 MiB.

## What counts as a change

| Change | Can fail `--fail-on` |
|---|---|
| `tool_added`, `server_added` | yes |
| `description_changed`: description, title or instructions, also inside a schema | yes |
| `input_schema_changed` | yes, unless it only accepts less |
| `output_schema_changed`, `metadata_changed` | yes, at `low` |
| `annotation_changed`, such as no longer read only | yes, unless it only promises more |
| `permission_weakened`, `default_permission_weakened` | yes |
| `permission_tightened`, `tool_removed`, `server_removed`, `server_changed` | no |
| `review_required`: one side is incomplete or missing | no |

Objects are compared without regard to the order of their keys. The order of an array
is ignored only where it has no meaning: servers, tools, and `required`, `enum`, `type`,
`anyOf`, `oneOf`, `allOf` and `dependentRequired` in a schema. It counts everywhere
else, for example in `prefixItems` and inside a `default`. A hint that is not stated has
the default of the MCP specification.

The report shows a description as a short hash and its length, and a schema change as the
place and the kind of change. Texts, defaults, patterns and choices are not repeated, since
they can hold confidential text or instructions. Open the manifest at the place shown.

## Limits

- The manifest is taken as written. Whether it is current, complete, or from the real
  server is not checked; `status` is the statement of whoever wrote it.
- Annotations are what the server says about itself. They raise or state a severity and
  never prove that a tool is harmless.
- Schemas are compared by their text. `$ref` is not followed, and two different ways to
  write the same rule are a change. Whether more or less is accepted is known for
  properties, `required`, `type`, `enum` and limits; the rest is "changed".
- A renamed server or tool is one removed and one added.
- A server is joined to the agents that use it by its name, and only in the
  [map of the Compare view](usage.md#one-map-for-both-revisions).
