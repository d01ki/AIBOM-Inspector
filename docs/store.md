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

`--with-findings` also stores what the agents may do, which a [policy](policy.md) on new
capabilities needs. That includes the roles and resource names in `aibom-identity.yaml`.

`--latest` takes the latest scan that analyzed every source file. A failed scan is never
stored, and one that is incomplete does not take the place of a complete one here.

## Let a worker scan

Instead of scanning and pushing yourself, put a job into the queue of the organization:

```bash
aibom store submit https://github.com/owner/repo --ref main --org acme --project shop
aibom store jobs --org acme
aibom store cancel JOB_ID --org acme
```

and run one or more workers, as a login of that organization:

```bash
aibom store worker --org acme --timeout 600 --memory 2048
```

| State | Meaning |
|---|---|
| `queued` | waits, also between two attempts |
| `running` | a worker has it |
| `succeeded` | stored, every source file was analyzed |
| `incomplete` | stored, but some source files could not be analyzed |
| `failed` | nothing stored; `reason` says why |
| `cancelled` | nothing stored |

- A source is a repository on the hosts that the web API allows too, or `dir:NAME`, a
  folder below the one given to the worker by `--root`. Without `--root`, no local folder
  can be read.
- `source_unavailable`, `timeout` and `worker_lost` are tried again, after 30, 60, ...
  seconds, up to `--attempts` (3). Other reasons would repeat and end the job:
  `source_invalid`, `memory_limit`, `size_limit`, `scan_failed`, `result_refused`.
- The same scan waits only once, however often it is submitted.
- Each scan is a process of its own, without the database address or other variables of
  the worker, with limits for time, memory and file size. Its folder is removed when it
  ends, fails, is cancelled or runs out of time. If the worker itself is killed, the scan
  stops as well, and the next worker on that machine removes the folder.
- A worker that was silent for 60 seconds loses the job and can no longer store it.
- Scans are offline: no `--resolve` and no `--vulns`. An `aibom-identity.yaml` in the source
  is used; if it cannot be read, the run is stored without what its agents may do.

Workers need Linux.

## See what became of it

```bash
aibom store dashboard --org acme          # http://127.0.0.1:8765, needs "aibom[db,server]"
aibom store findings --org acme --project shop -e prod
aibom store assets --org acme --search gpt
aibom store describe-asset asset:model:78cc... --org acme --project shop --owner "ML platform" --criticality high
```

The dashboard shows projects, assets and findings, and leads from each to the file and line.
It has no login: it shows what the database login in `AIBOM_DATABASE_URL` may see. So it
only listens on this computer, and it only reads. Other users of the same computer can open
it while it runs. Do not forward the port.

| State of a finding | Meaning |
|---|---|
| `open` | the latest scan shows it; "came back" if an earlier one had confirmed it as gone |
| `resolved` | gone, and the scan that shows that would have found it |
| `unconfirmed` | gone, but that scan could not tell: see the reason |

Reasons: files could not be analyzed, the result has no findings, the rule was ignored,
vulnerabilities were not looked up, the model's page was not read (`--resolve`), or the
settings left more out than before. To confirm a fix, scan again in the same way.

"Not collected" and "findings not recorded" are not zero, and the numbers of a partly
analyzed scan are marked as "at least".

## How long results stay

Without a period, for ever. The owner sets one; any member, for example a daily job, then
removes what is older:

```bash
aibom store retention acme 365      # as the owner; 0 keeps everything
aibom store prune --org acme
```

Age counts from the arrival in the store. The latest complete run of each environment
stays, however old it is.

## Who sees what

- A login sees organizations it was granted, and nothing of others. PostgreSQL checks
  this for every row (row-level security), so it holds for direct SQL as well.
- An organization that does not exist and one that is not open to the login give the same
  error.
- What a login may do depends on its role in the organization
  (`aibom store grant acme alice --role viewer`). Each role may do what those above it may:

  | Role | May |
  |---|---|
  | `viewer` | read |
  | `developer` (default) | add results and jobs, describe assets, check the policy, ask for an [approval](policy.md#approvals), prune |
  | `approver` | decide on requests of others, read the audit log |
  | `admin` | set the policy and the retention period, change members, set the department of a project |

- A member can be bound to departments (`grant --department sales`). They see the projects
  of these departments only, and a project that they add belongs to the first one. A project
  without a department is seen by members of all departments only.
- Setting policies and changing members needs an `admin` of all departments; reading the
  audit log an `approver` of all departments. Nobody changes their own role.
- A new member needs rights on the tables, so only their owner can `grant`. After that an
  admin uses `members`, `member-change` and `project-department`.

- Logins cannot change results, and remove them only by `prune`, by
  the period that the owner set. They can change the progress of jobs.
- The name in an approval or in the audit log is the database login. Give each person one of
  their own; who shares a login cannot be told apart.
- A superuser or a login with `BYPASSRLS` is refused for `push`, `history` and `export`,
  because PostgreSQL would not check it.
- Do not make ordinary logins members of the owner's role.

## Lists for an audit

```bash
aibom store ledger assets --org acme -o assets.csv
aibom store ledger findings --org acme -o findings.json --format json
```

The lists are `assets`, `findings`, `policy`, `approvals`, `audit` and `members`. They are
read by the login that asks, so they hold what it may see and nothing else; the JSON says
who made it and whether that login sees all departments. Texts go through the redaction
again. In CSV, a text that a spreadsheet would take for a formula starts with `'`.

An environment without a finding has a row that says why: not collected, findings not
recorded, or a scan that found none.

## What is stored

Organizations, projects, environments, runs, compositions, components and their declared
versions, relationships, evidence (file, line, redacted line), findings, and the agent
analysis if the scan had one, and the owner and criticality given for an asset. Jobs keep the source, the ref and a reason code. Prompt texts, full source and local paths are not. Values go
through the redaction of the scanner again, so this also applies to older files.

What it cannot do: [limitations](limitations.md#result-store).
