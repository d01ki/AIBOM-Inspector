# Capability drift

The same agent, model and SDK in four revisions. Nothing here is run, and the
bucket does not exist.

| Revision | The agent's tool `update_report` | `aibom diff baseline <revision> --capabilities` |
|---|---|---|
| `baseline` | reads below `team/`, a person is asked first | no change |
| `candidate` | writes anywhere in the bucket, nobody is asked | access changed, approval weakened |
| `unreadable` | is loaded at run time | review required, never "removed" |
| `fixed` | as in `baseline` | no change |
