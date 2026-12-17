# Scanner coverage and improvement plan

This scorecard covers the root `agent-security-scanner-mcp` package. It separates what ran, what the results mean and which claims still need evidence. A letter grade describes reported findings in the processed inputs. It cannot establish that a server or package is safe.

## How to read a result

| Result | Meaning | How to use it |
| --- | --- | --- |
| `complete` | The selected, eligible inputs were processed. | Read the scope and engine status alongside any grade. |
| `partial` | Some work succeeded, but at least one input or required step failed or a limit truncated the run. | Keep the reported findings. Review the reason before comparing runs. |
| `not_scanned` | No eligible input was processed. | Check the path, supported formats and error details. |

Project and MCP scans return `grade: null` for the last two states. An ungraded project cannot pass policy. History excludes such runs from trends and comparisons so unfinished work cannot make earlier issues appear fixed. Apify withholds the posture score on incomplete results.

- **MCP** checks local JavaScript, TypeScript and Python source files with extensions `.js`, `.ts`, `.py`. With `--manifest`, check `manifest_status` as well. A missing optional manifest still allows a source grade. A successful manifest-only grade applies solely to `server.json`. Use full verbosity for the list of processed files.
- **Project** counts returned file results. The optional semantic adapter has its own status. Auto mode can complete using the primary engine alone. The project response counts files by `semantic_status`.
- **Single file** distinguishes semantic analysis that completed, was disabled, was unavailable or failed. The bundled parser currently prints text where the adapter expects JSON. A semantic-only request therefore reports an error on this build. An explicit request for both engines reports partial coverage if only the primary engine ran. This is separate from the `cr-agent` CLI.
- **Package names** use offline snapshots. `matched` means a list or SDK entry, `possible_match` means a Bloom filter hit, `not_in_snapshot` means the snapshot lacks that name, and `unknown` means the lookup had no data. Legacy counts group possible and exact matches. Publisher identity, package contents and current registry state remain unverified.
- **Hooks** use Claude Code's [command hook protocol](https://code.claude.com/docs/en/hooks). The write hook checks inserted text for prompt risks after a change. Only the optional Bash guard can deny a command before it runs. A stdin test cannot confirm installation in a particular client.

## Baseline and evidence

The source baseline is [ef3f20e](https://github.com/sinewaveai/agent-security-scanner-mcp/commit/ef3f20e1de3b8c62861f90231ad1caa6ca3404ac). Its package manifest says 4.5.8. The [npm 4.5.10 metadata](https://registry.npmjs.org/agent-security-scanner-mcp/4.5.10) refers to the same Git commit. The npm tarball differs in several files including the entry point and single-file wrapper. The MCP and project grading modules, package lookup, hook installer and semantic adapter match byte for byte. Publish the artifact digest alongside the commit when comparing releases.

| Check | Evidence at the baseline |
| --- | --- |
| Empty input | An empty project and a Go-only MCP directory both returned A for zero files. Regression tests now require a null grade. |
| Package lookup | A bundled name match could recommend a package as safe. The response now states `trust_assessed: false`. |
| Hook registration | The old dry run emitted lowercase hyphenated event names and flat command objects. The installer now writes nested command handlers and migrates its own entries. |
| Rule inventory | The source tree and npm 4.5.10 have the same aggregate declaration and default loader counts below. |
| External accuracy | No independently reproduced results are available here for OWASP Benchmark Python, third-party MCP servers, jailbreaks or email instructions. No external scores are attributed to this build. |

### Rule inventory

From the repository root with PyYAML installed, run the following offline checks.

```bash
python3 scripts/rule_inventory.py --include-loader
npm pack --ignore-scripts --dry-run --json | python3 scripts/rule_inventory.py --check-pack
```

| Measure | Source baseline |
| --- | ---: |
| YAML files counted, excluding three test files | 1,800 |
| Declarations, including 52 top-level list entries | 2,433 |
| Distinct declared IDs | 1,794 |
| IDs used more than once | 530 |
| Default loader entries | 1,258 standard and 165 taint |
| Distinct IDs in those entries | 1,101 |
| Distinct declared IDs absent from this loader | 693 |

The difference of 1,010 compares declarations with loader entries. Repeated IDs, separate formats and different consumers prevent attributing that difference to 1,010 uniquely inactive rules. The loader reports 741 skipped declarations without usable patterns. Its other counters include individual patterns. The number of declarations that retain every intended condition remains unverified. No count here measures runtime accuracy.

### Rule provenance

Of 2,433 declarations, 518 include a recognized source field, 11 include license metadata, and none include both. The inventory looks for explicit metadata fields and does not infer ownership from directory names or general references.

One declaration carries a [Semgrep Rules License](https://semgrep.dev/legal/rules-license/) tag. The published terms restrict distribution and service use. The root npm package excludes the tagged file pending a rights review. CI checks the actual npm file list against tagged paths. Ten declarations carry a Commons Clause label. The exclusion does not address prior releases, source checkouts, other distributions or untagged material. Confirm rights and attribution with the maintainers and counsel.

### Benchmark context

The [historical report](./RESULTS.md) recorded 43 positive cases and 34 negative cases across five files. The [later saved run](./results/2026-02-03_223749_4ed903d.json) records 129 true positives and 76 false negatives. These are different snapshots. Neither is a current release score.

The source corpus contains 17 files. The [benchmark runner](./benchmark_runner.py) selects 16 and imports the analyzer from `src/`. Its annotation parser counts 253 positive, 150 safe and one false-positive-prone annotation in the selected files. The [benchmark workflow](../.github/workflows/benchmark.yml) applies a precision threshold to this internal corpus. That result alone cannot establish recall or the behavior of the shipped CLI.

## Improvement plan

| Milestone | Work and acceptance criteria |
| --- | --- |
| This change | Publish coverage and limitations. Exercise empty, partial, complete and failed inputs, offline package lookups, stdin hook events and the npm file list in CI. |
| Before the next release | Reconcile source and npm contents in a clean build. Record the commit, artifact digest and environment. Verify hook registration in a supported Claude Code client. Keep semantic analysis marked unavailable until its interface passes an end-to-end contract test. Review redistribution rights for each rule source. |
| Next 30–90 days | Give every rule declaration a stable origin, license, owner and test status. Publish a coverage table for each distribution. Require a versioned dataset, per-category denominators, skipped counts, precision, recall, false-positive rate and error rate before adopting any external baseline. Reject incomplete comparisons. |
| Next 90–180 days | Compare proposed engine or review changes on the same frozen evidence. Report review cost, privacy constraints and the share of findings independently confirmed. Track unreviewed and inconclusive cases separately. Require a documented decision before changing engines, sending source to a model or making new trust claims. |

Measure confirmation as independently confirmed findings divided by **all** findings in a fixed evaluation set. Publish the numerator, denominator, evidence criteria and review date. Report an empty denominator as unavailable.
