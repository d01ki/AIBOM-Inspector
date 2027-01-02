# Organization policy

## Overview

Checks models, destinations, new capabilities and coverage against rules from outside of the code.

## Entry points

- `aibom policy-check <path> --policy FILE [--baseline DIR] [--trial] [-o FILE]`
- `aibom store policy-set | policy-check | policy-log`
- `aibom store approval-request | approvals | approve | reject | withdraw | revoke-approval`
- `aibom store audit`

## Source

`src/aibom/org_policy.py`, and `src/aibom/store/policies.py`, `src/aibom/store/approvals.py` for
stored runs.

## Depends on

The inventory, `data_flows`, `capability_drift` and `analysis_quality`. It detects nothing.

## Normal paths

Met: exit code 0. A violation of an enforced rule: 1. On trial: the same items, 0.

## Error paths

A policy that is missing, invalid, or inside of the scanned code: exit code 2.

## Boundaries

- Nothing in the scanned code can relax the policy, its data manifest included.
- Nobody approves their own request; an approval ends, and covers one exact item.
- Not known and not evaluated are neither met nor a violation.

## How to verify

`pytest tests/test_org_policy.py tests/test_store_approvals.py`; the smoke check below.

## Expected results

All pass. The store tests need PostgreSQL's `initdb`, see *Result store*.

## Evidence

pytest output, and the JSON result of the smoke check.

## Known gaps / what usually breaks

Stored runs have no destinations of tools, and without `--with-findings` no privileges: a check
must then say *not evaluated*, never *met*. A new kind of `CapabilityChange` needs a look at
`effects_gained`.

```json verify
{
  "id": "policy",
  "paths": ["src/aibom/org_policy.py", "examples/org-policy/**"],
  "tests": ["tests/test_org_policy.py", "tests/test_store_approvals.py"],
  "smoke": [
    {
      "name": "an agent that gains a write is blocked",
      "cmd": ["{py}", "-m", "aibom.cli", "policy-check", "examples/capability-drift/candidate",
              "--baseline", "examples/capability-drift/baseline",
              "--policy", "examples/org-policy/policy.toml", "-o", "{out}/policy.json"],
      "expect_exit": 1,
      "expect_output": "BLOCKS violation",
      "expect_files": ["{out}/policy.json"]
    }
  ],
  "ui": [],
  "manual": []
}
```
