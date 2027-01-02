# Result store

## Overview

Scan results in PostgreSQL, separated by organization. Optional: nothing else may need it.

## Entry points

- `aibom store migrate | org-create | grant | revoke | push | history | export`
- `aibom store submit | jobs | cancel | worker | retention | prune`
- `aibom store dashboard | findings | assets | describe-asset`
- `aibom store members | member-change | project-department | ledger`
- `aibom scan --with-findings -o`

## Source

`src/aibom/store/`, its page in `src/aibom/store/web/`

## Depends on

The saved scan JSON (*Scan pipeline*) and its ids. The `db` extra and a PostgreSQL server.

## Normal paths

A result is sent, listed, and comes back equal, by run or by time.

## Error paths

- No driver, no address, no tables, newer tables: exit code 2 with what to do.
- A run id with another content: refused, and nothing of the attempt stays.
- Errors never show the password or the content.

- A job that fails, is cancelled or is taken over stores nothing and leaves no folder.

- A finding that is gone stays unconfirmed if the later scan could not have shown it.

## Boundaries

- The dashboard answers only requests for this computer, and only GET.

- Another organization: not readable, not writable, not even by SQL or by reference.
- A role or department that does not allow something: refused by the database as well.
- A superuser is refused.
- Findings that were not sent are not zero findings.

## How to verify

| Check | Proves |
|---|---|
| `pytest tests/test_store.py` | results, organizations and schema, against a temporary PostgreSQL server |
| `pytest tests/test_store_jobs.py` | the queue, the worker with real processes, and retention |
| `pytest tests/test_store_overview.py` | findings over time, search, and the local server |
| `pytest tests/test_store_access.py` | the permission table, departments, and the lists for an audit |
| `python scripts/verify_ui.py --fixture store` | the page in a browser, from a project to a line; names stay text |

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
  "paths": ["src/aibom/store/*.py", "src/aibom/store/migrations/*.sql",
            "src/aibom/store/web/*", "scripts/verify_store_ui.py"],
  "tests": ["tests/test_store.py", "tests/test_store_jobs.py", "tests/test_store_overview.py",
            "tests/test_store_access.py"],
  "smoke": [
    {
      "name": "the store explains itself without a database",
      "cmd": ["{py}", "-m", "aibom.cli", "store", "--help"],
      "expect_exit": 0,
      "expect_output": "PostgreSQL"
    }
  ],
  "ui": ["store"],
  "manual": ["A worker job that clones a live repository (network)."]
}
```
