# Policy of an organization

`aibom policy-check` compares a directory with rules that are kept outside of it: which
models are allowed, where data may be sent, which capabilities an agent must not gain, and
whether every file must have been analyzed. [An example](../examples/org-policy/policy.toml).

```bash
aibom policy-check examples/capability-drift/candidate \
  --baseline examples/capability-drift/baseline \
  --policy examples/org-policy/policy.toml
```

It exits with 1, because a tool in the candidate now writes and no longer asks first.

| Section | A violation is | Not known is |
|---|---|---|
| `models` | a model that no entry of `allow` matches (`provider/name`, `*` is a wildcard) | a model name decided at run time; a provider that the code does not name |
| `egress` | a model provider or host that is not in `allow` | a tool whose code or recipient is not in the repository |
| `capabilities` | a confirmed change that gives an agent an effect of `deny_added` | a change that one side could not be read for |
| `analysis` | a production source file that was not analyzed | — |

- A missing section is not checked. A key that is not known is an error.
- "Not known" is listed and does not block. `unknown = "deny"` under `[analysis]` makes it block.
- Without `--baseline` the `capabilities` section is *not evaluated*, which is not "met".
- Every result names the version and a digest of the rules that were applied.

## Try it first

`--trial` shows the same items with their reasons and the number for each rule, and exits
with 0. `mode = "trial"`, for the policy or for one section, does the same permanently.

## What a pull request cannot do

- The policy file must not be inside of the scanned code or the baseline, also not by a link.
- `ignore_rules`, `disable_detectors` and `min_confidence` of the repository are not used.
- The repository's data manifest is not used: it could call a destination internal.
- A repository can have rules of its own, in `[policy]` of `aibom.toml`. They are checked
  separately, so they can add violations and never remove one of the organization.

Whoever can change the command in the pipeline can still leave the check out or name another
file. Run it from a workflow that the pull request cannot change.

## In the result store

```bash
aibom store policy-check --org acme --trial examples/org-policy/policy.toml
aibom store policy-set acme examples/org-policy/policy.toml
aibom store policy-check --org acme
aibom store policy-log --org acme --project shop
```

The first line shows how many scanned environments a policy would affect before it is in
force, and stores nothing. Only the owner of the tables can put a policy in force. Each
version stays, and each result is kept with the version that it was made with.

New capabilities are found by comparison with the last complete run that a check found
without any, or else with the oldest one. So a capability does not pass because it is in two
runs in a row. Runs that were stored without `--with-findings` do not say which operations and
permissions agents have. What they do show is checked, and `capabilities` is *not evaluated*
as well; that ends with the second run that has them. An approval from before may have to be
asked for again, as agents get their names only then. Stored results name
model providers but not the hosts that tools send to, so `egress` is *not evaluated* for
those; use `aibom policy-check` on the code. If a scan left detectors out, the component
rules are *not evaluated* as well.

## Approvals

Something that breaks the policy can be accepted for a time. `policy-check` shows an id for
each item:

```bash
aibom store approval-request 3f2a9c01d4e5b677 --org acme --project shop \
  --reason "Needed until the move to the new model" --until 2027-03-01
aibom store approvals --org acme --state pending
aibom store approve 0d9f... --org acme --note "agreed with the security team"
aibom store policy-check --org acme
```

- The item, a reason and a last day (at most 366 days ahead) are required. The database
  fills in who asked, who decided and when; the client cannot.
- Approving needs the role `approver`, and nobody can approve their own request. The
  database checks both, so this holds for direct SQL as well.
- An approval counts for one project and environment, and for exactly that item. Another
  declared version of a model, other operations or targets of a tool, or another agent that
  sends data need a new one: the check blocks again and says *changed since it was approved*.
- After its last day the next check blocks again. Nothing runs by itself: call
  `aibom store policy-check` on a schedule, and after each scan.
- `reject`, `withdraw` (one's own) and `revoke-approval` end a request or an approval.
- `aibom policy-check` on a directory does not know approvals, as it reads no database.

`aibom store audit` lists who added runs, policies, requests and decisions, and who changed
members, owners of assets and the retention period. Triggers write it, and no login can change it.
