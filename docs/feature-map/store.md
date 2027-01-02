# Result store

## Overview

Scan results in PostgreSQL, separated by organization. Optional: nothing else may need it.

## Entry points

- `aibom store migrate | org-create | grant | revoke | push | history | export`
- `aibom scan --with-findings -o`

## Source

`src/aibom/store/`

## Depends on

The saved scan JSON (*Scan pipeline*) and its ids. The `db` extra and a PostgreSQL server.

## Normal paths

A result is sent, listed, and comes back equal, by run or by time.

## Error paths

- No driver, no address, no tables, newer tables: exit code 2 with what to do.
- A run id with another content: refused, and nothing of the attempt stays.
- Errors never show the password or the content.

## Boundaries

- Another organization: not readable, not writable, not even by SQL or by reference.
- A superuser is refused.
- Findings that were not sent are not zero findings.

## How to verify

| Check | Proves |
|---|---|
| `pytest tests/test_store.py` | all of the above against a temporary PostgreSQL server |

## Expected results

All pass. Without PostgreSQL's `initdb` the database tests are skipped (NOT RUN); CI sets
`AIBOM_REQUIRE_POSTGRES=1`, which makes that a failure.

## Evidence

pytest output.

## Known gaps / what usually breaks

A new table without the policy: `test_every_table_is_covered_by_the_policy` fails. A
released migration must not be edited, only followed by a new one.

```json verify
{
  "id": "store",
  "paths": ["src/aibom/store/*.py", "src/aibom/store/migrations/*.sql"],
  "tests": ["tests/test_store.py"],
  "smoke": [
    {
      "name": "the store explains itself without a database",
      "cmd": ["{py}", "-m", "aibom.cli", "store", "--help"],
      "expect_exit": 0,
      "expect_output": "PostgreSQL"
    }
  ],
  "ui": [],
  "manual": []
}
```
