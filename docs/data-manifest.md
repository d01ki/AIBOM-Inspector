# Data manifest

Code shows that an agent reads a bucket and calls a provider. It does not show that the
bucket holds customer data, or that somebody approved the provider. `aibom-data.yaml`
states that, and `aibom data-flows` joins it with what the code can do.

```bash
aibom data-flows examples/data-flows
aibom data-flows . --as-of 2027-01-31 -o data-flows.json
```

The web app shows the same under "Data flows", and a scan returns it as `data_flows`.
Without the manifest, only the destinations in the code are listed (`not_classified`).

## Two questions, two answers

| | Field | Values |
|---|---|---|
| Can it be sent? | `sending` | `possible`, `assumed`, `denied_by_policy`, `not_found` |
| Was it sent? | `observed.state` | `recorded`, `not_recorded` |

`possible` means that an agent gets the data and has the destination as a way out, and
that the code shows both. It does not mean that the data was sent. `assumed` means that a
step rests on something the code does not show, and the step says what: the model decides
what it passes to a tool, or a handoff passes the conversation on. `denied_by_policy`
needs an explicit Deny in the policies of `aibom-identity.yaml`. `not_found` is a
transmission that only a record shows.

`recorded` comes only from `observations`, and the named file must be in the repository.
The tool checks that the file exists; it does not read it. `not_recorded` does not mean
that nothing was sent.

## Three states of a control

| `state` | Meaning |
|---|---|
| `in_place` | stated, and the named document is in the repository; or the code asks a person |
| `missing` | known not to be there: stated as absent, approved for other data only, expired, or no tool on the way asks a person |
| `not_confirmed` | nothing is stated, or the statement has no document that can be opened here |

- `destination_approval` is required for everything that is not `public`. It is judged
  from `approved_for` and `approval_expires`, for the day of the scan or `--as-of`.
- `human_approval` is read from the code (`needs_approval`, `require_approval`). If an
  agent can get the data in two ways, it is in place only if both ask.
- Other controls have free names. They are required by `required_controls`.

The `status` of the report is the worst required control: `missing_control`,
`not_confirmed` or `no_open_control`; or `no_flow_found`. Flows that a policy denies do not
count. The exit code is 0 for every status and 2 for a manifest that cannot be used.

## Format

```yaml
schema_version: 1

data:
  - id: orders
    classification: confidential        # public | internal | confidential | restricted
    resources: ["arn:aws:s3:::demo-orders/*"]   # at least one of these four
    tools: ["app/agent.py:read_order"]          # a function that returns it
    mcp_servers: [crm]                          # by the name in the code
    prompts: ["app/agent.py"]                   # files whose prompts contain it

destinations:
  - id: openai
    provider: openai                    # or host, mcp_server, operation, resource
    external: true
    approved_for: [internal, confidential]      # []: for nothing
    approval_evidence: docs/approval-openai.md  # a file of this repository
    approval_reference: SEC-123                 # shown, but never enough on its own
    approval_expires: 2027-12-31

required_controls:
  - classification: confidential
    controls: [redaction]

controls:
  - kind: redaction
    destination: openai
    data: orders                        # without it: for all data
    state: in_place                     # in_place | absent
    evidence: docs/redaction.md

observations:
  - data: orders
    destination: openai
    evidence: records/egress.json
    last_seen: 2026-12-01
```

`host` accepts `*.example.com`. Unknown keys, unknown ids, paths outside of the repository
and anything that looks like a credential are errors. Keep the data itself and log
contents out of the manifest.
