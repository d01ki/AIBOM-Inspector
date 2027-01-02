# Evidence for AI governance frameworks

`aibom governance` lists items of three frameworks. For each one it shows what a scan found,
what is missing, and who checked the rest by hand.

```bash
aibom governance . --framework nist-ai-rmf --reviews examples/governance/reviews.yaml
```

**It is no assessment.** It never says that a framework, a standard or a law is met, and no
state means that. A scan sees a repository; these items are about an organization.

| Framework | Version used |
|---|---|
| AI事業者ガイドライン 本編 | 1.2 (2026-03-31) |
| NIST AI RMF | 1.0 (2023-01); the draft of 2.0 from December 2026 is not used |
| ISO/IEC 42001, Annex A | 2023, edition 1 |

- The items are a selection: those to which a scan can add something, and event logs, to
  which it cannot. An item that is not listed is not one that is met.
- The topics are in our words. They were compared on 2027-01-02 with excerpts of the
  publishers' documents, as a search shows them, and not with the full documents. For
  ISO/IEC 42001, whose text is not public, only descriptions by others were available.
  Compare them with the originals before you use the list in an audit.

## What a scan adds

| State | Meaning |
|---|---|
| `found` | the scan has it, for every file |
| `incomplete` | a part is missing: a file that was not analyzed, a model without a pinned revision, a control that is not confirmed |
| `nothing_found` | everything was read, and there is none |
| `not_collected` | nobody looked: no vulnerability lookup, no [data manifest](data-manifest.md) |

The command is offline, so known vulnerabilities are always `not_collected` here.

## What a person adds

[The file](../examples/governance/reviews.yaml) names the framework and its version, the
item, who checked it, when, and where the evidence is. These are statements; the tool shows
them and does not verify them. A review of another version of the framework is *outdated*,
and its manual evidence counts as missing again.
