# Pull request summary

`aibom pr-summary` compares the target branch with a pull request and writes one
comment-sized Markdown text: components, paths and findings, agent capabilities, recorded
MCP servers, and how much of the code could be analyzed.

```bash
aibom pr-summary examples/capability-drift/baseline examples/capability-drift/candidate
aibom pr-summary ../base . -m summary.md -o summary.json --fail-on high
```

For a local branch, check out the target next to it first:

```bash
git worktree add ../base "$(git merge-base origin/main HEAD)"
```

It runs offline and **posts nothing**. It reads no token and writes only the files that
`-m` and `-o` name; without `-m` the Markdown goes to stdout and every message to stderr.

## Five answers

| `result` | Headline | Meaning |
|---|---|---|
| `changed` | Same components, different behavior | the component list is identical, something else is not |
| | Components changed; Components and behavior changed | the component list differs |
| `review_required` | Needs a review | there are differences, but one side could not be read for any of them |
| `not_analyzed` | Not everything could be analyzed | a source file or a whole comparison failed, and nothing else is confirmed |
| `no_change_found` | No change found in what could be resolved | every file was analyzed, but a value is only known at run time |
| `no_change` | No change | everything that was compared is the same |

A confirmed change next to a file that was not analyzed is `changed` with `complete:
false`, and the text says that there may be more. What is gone only because its file no
longer parses is "not confirmed", and `bom_identical` is then `null`.

An MCP or identity manifest that cannot be used is shown as a comparison that failed. If
no revision has `aibom-mcp.json`, MCP servers are "Not compared". For the two manifests,
see [MCP manifest](mcp-manifest.md) and [usage](usage.md).

## Output and exit codes

The Markdown lists the 10 most severe changes (`--max-changes`, up to 100) and says how
many are left out. `-o` has all of them, with `schema_version`, `areas`, `coverage` for
both sides, `not_analyzed`, `failed` and `not_known`.

| Exit code | When |
|---|---|
| 0 | the summary was written |
| 1 | `--fail-on` was met, by the same rules as `aibom diff`; or `--fail-on-incomplete` was given and a file or a comparison was not analyzed. The summary is written first |
| 2 | a directory or a manifest named with `--mcp-manifest` is missing, or a file could not be written |

Names, paths and values from the repository are shown as code or escaped, so that they
cannot add links, images, mentions or headings to the comment. Prompts, descriptions and
credentials are not in either output.

## In GitHub Actions

This shows the summary on the page of the workflow run. It needs no write permission.

```yaml
name: AI changes
on: pull_request
permissions:
  contents: read
jobs:
  summary:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          path: head
          fetch-depth: 2
          persist-credentials: false
      - run: pipx install "git+https://github.com/d01ki/AIBOM-Inspector"  # better: @<commit>
      # The checkout is the merge commit; its first parent is the target branch.
      - run: git -C head worktree add ../base HEAD^1
      - run: aibom pr-summary base head -m summary.md -o summary.json
      - run: cat summary.md >> "$GITHUB_STEP_SUMMARY"
```

A comment on the pull request is a separate decision: it is visible to everybody who can
read the repository. Add the permission and the step only if you want it.

```yaml
    permissions:
      contents: read
      pull-requests: write
    steps:
      # … the steps above, then:
      - if: github.event.pull_request.head.repo.full_name == github.repository
        env:
          GH_TOKEN: ${{ github.token }}
        run: >-
          gh pr comment ${{ github.event.pull_request.number }} --repo ${{ github.repository }}
          --body-file summary.md --edit-last --create-if-none
```

A pull request from a fork has a read-only token, so the condition leaves it out. Do not
switch to `pull_request_target` for it: that runs with the rights of the target branch.
