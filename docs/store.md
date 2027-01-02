# Result store (PostgreSQL)

`aibom store` keeps scan results, so that an earlier state can be looked up. It is
optional. Scans, comparisons and the web UI work without a database.

Needs PostgreSQL 13 or later and the driver:

```bash
pip install "aibom[db]"
```

The Docker image does not contain the driver.

## Set up

Use two kinds of database login: one that owns the tables, and ordinary ones that add and
read results. Create them with the tools of your database; aibom creates no logins.

The address is read from the environment variable `AIBOM_DATABASE_URL`, for example
`postgresql://owner@db.example.com/aibom?sslmode=verify-full`. Keep the password out of it:
PostgreSQL's `~/.pgpass` or `PGPASSWORD` works. There is no option for the address, because
other users of a machine can see command lines. Without `sslmode`, PostgreSQL's driver
accepts an unencrypted connection, so set it for a database on another machine.

As the owner:

```bash
aibom store migrate                  # creates or updates the tables in the schema "aibom"
aibom store org-create acme
aibom store grant acme ci_acme       # the login ci_acme may read and add results of acme
```

`aibom store revoke acme ci_acme` takes the access away, also for open connections.

## Add a result

As `ci_acme`:

```bash
aibom scan ./app --with-findings -o result.json
aibom store push result.json --org acme --project shop --environment prod --create
```

`--create` adds the project and the environment if they are missing. Without it, a
misspelled name is an error.

| Sent | Result |
|---|---|
| the same result again | `already stored`, nothing changes, exit code 0 |
| another scan with the same content | a new run that shares the stored composition |
| another content under a stored run id | error, and the stored run stays as it is |

## Look at earlier states

```bash
aibom store history --org acme --project shop
aibom store export --org acme --project shop --run run:0270e9b0... -o then.json
aibom store export --org acme --project shop --environment prod --at 2027-01-31T12:00:00Z -o then.json
```

`export` writes the JSON that was sent. `--at` takes the latest scan up to that time in the
environment. `history` tells "0 findings" from "findings not recorded" (a result without
`--with-findings`) and marks scans in which files could not be analyzed.

Exit codes: 0 done, 2 error (not found, no access, no database, not a result).

## Who sees what

- A login sees organizations it was granted, and nothing of others. PostgreSQL checks
  this for every row (row-level security), so it holds for direct SQL as well.
- An organization that does not exist and one that is not open to the login give the same
  error.
- Logins can read and add. They cannot change or delete what is stored.
- A superuser or a login with `BYPASSRLS` is refused for `push`, `history` and `export`,
  because PostgreSQL would not check it.
- Do not make ordinary logins members of the owner's role.

## What is stored

Organizations, projects, environments, runs, compositions, components and their declared
versions, relationships, evidence (file, line, redacted line), findings, and the agent
analysis if the scan had one. Prompt texts, full source and local paths are not. Values go
through the redaction of the scanner again, so this also applies to older files.

What it cannot do: [limitations](limitations.md#result-store).
