# Path and change accuracy

31 labeled synthetic cases, aibom 0.1.0, dataset `41dd6d9b4855`. Small cases written by the tool's author: not an estimate for real repositories.

## Paths in each revision

| Category | Precision | Recall | TP | FP | FN |
|---|---:|---:|---:|---:|---:|
| **All** | 0.893 | 0.862 | 25 | 3 | 4 |
| language: python | 0.933 | 0.824 | 14 | 1 | 3 |
| language: typescript | 0.846 | 0.917 | 11 | 2 | 1 |
| situation: added | 0.889 | 0.667 | 8 | 1 | 4 |
| situation: benign | N/A | N/A | 0 | 0 | 0 |
| situation: removed | 0.800 | 1.000 | 4 | 1 | 0 |
| situation: unanalyzable | 0.833 | 1.000 | 5 | 1 | 0 |
| situation: unchanged | 1.000 | 1.000 | 6 | 0 | 0 |
| situation: unresolved | 1.000 | 1.000 | 2 | 0 | 0 |
| region: external_content | 1.000 | 1.000 | 1 | 0 | 0 |
| region: instruction | 0.905 | 0.950 | 19 | 2 | 1 |
| region: user_message | 0.833 | 0.625 | 5 | 1 | 3 |
| evidence: potential | 0.667 | 1.000 | 2 | 1 | 0 |
| evidence: proven | 0.920 | 0.852 | 23 | 2 | 4 |

## Added and removed

| Category | Precision | Recall | TP | FP | FN |
|---|---:|---:|---:|---:|---:|
| **All** | 0.750 | 0.706 | 12 | 4 | 5 |
| language: python | 0.750 | 0.600 | 6 | 2 | 4 |
| language: typescript | 0.750 | 0.857 | 6 | 2 | 1 |
| situation: added | 0.889 | 0.667 | 8 | 1 | 4 |
| situation: benign | N/A | N/A | 0 | 0 | 0 |
| situation: removed | 1.000 | 0.750 | 3 | 0 | 1 |
| situation: unanalyzable | 0.500 | 1.000 | 1 | 1 | 0 |
| situation: unchanged | N/A | N/A | 0 | 0 | 0 |
| situation: unresolved | 0.000 | N/A | 0 | 2 | 0 |
| region: external_content | 1.000 | 1.000 | 1 | 0 | 0 |
| region: instruction | 0.667 | 0.750 | 6 | 3 | 2 |
| region: user_message | 0.833 | 0.625 | 5 | 1 | 3 |
| evidence: potential | 0.667 | 1.000 | 2 | 1 | 0 |
| evidence: proven | 0.769 | 0.667 | 10 | 3 | 5 |

## Not decided

Not part of the numbers above. *Missed*: the result cannot be known from the code and the tool did not say so. *Extra*: it did not decide something that can be.

| | Reported | Missed | Extra |
|---|---:|---:|---:|
| paths | 4 | 0 | 0 |
| changes | 4 | 4 | 0 |
| files | 3 | 1 | 0 |

Not evaluated (language without path analysis): 1 case(s), 2 labeled row(s).

## Differences

- `py-added-agent-in-class` FN paths (candidate): remote_request > user_message > assistant > run_command > command_execution > proven
- `py-added-agent-in-class` FN changes (added): remote_request > user_message > assistant > run_command > command_execution > proven
- `py-added-handoff` FN paths (candidate): remote_request > user_message > ops > run_command > command_execution > proven
- `py-added-handoff` FN changes (added): remote_request > user_message > ops > run_command > command_execution > proven
- `py-added-langchain-system-prompt` FN paths (candidate): remote_request > instruction > operator > run_command > command_execution > proven
- `py-added-langchain-system-prompt` FN changes (added): remote_request > instruction > operator > run_command > command_execution > proven
- `py-proven-to-unresolved` FP changes (removed): remote_request > instruction > policy > run_command > command_execution > proven
- `py-removed-allow-list` FP paths (candidate): remote_request > instruction > styled > run_command > command_execution > proven
- `py-removed-allow-list` FN changes (removed): remote_request > instruction > styled > run_command > command_execution > proven
- `py-unanalyzable-baseline` FP changes (added): remote_request > instruction > ops > run_command > command_execution > proven
- `ts-added-chat-history` FP paths (candidate): remote_request > user_message > chat > runCommand > command_execution > potential
- `ts-added-chat-history` FN paths (candidate): remote_request > user_message > chat > runCommand > command_execution > proven
- `ts-added-chat-history` FP changes (added): remote_request > user_message > chat > runCommand > command_execution > potential
- `ts-added-chat-history` FN changes (added): remote_request > user_message > chat > runCommand > command_execution > proven
- `ts-proven-to-unresolved` FP changes (removed): remote_request > instruction > ops > runCommand > command_execution > proven
- `ts-unanalyzable-syntax` FP paths (candidate): remote_request > instruction > ops > runCommand > command_execution > proven
- `py-proven-to-unresolved` undetermined, missed changes: instruction > policy > run_command > command_execution
- `py-unanalyzable-baseline` undetermined, missed changes: instruction > ops > run_command > command_execution
- `ts-proven-to-unresolved` undetermined, missed changes: instruction > ops > runCommand > command_execution
- `ts-unanalyzable-syntax` undetermined, missed files (candidate): app/api/ops/route.ts
- `ts-unanalyzable-syntax` undetermined, missed changes: instruction > ops > runCommand > command_execution
