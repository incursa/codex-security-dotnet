# Upstream baseline

| Field | Pinned value |
| --- | --- |
| Repository | [https://github.com/openai/codex-security](https://github.com/openai/codex-security) |
| Commit | [`a843a8ccf00260c06a853838d94bee989088efaa`](https://github.com/openai/codex-security/commit/a843a8ccf00260c06a853838d94bee989088efaa) |
| Commit date | `2026-12-30T13:03:25-08:00` |
| Subject | `test: consolidate SDK, CLI, scanner and release contract checks (#4540)` |
| Package | `@openai/codex-security` version `0.17.0` |
| Source root | `sdk/typescript` |
| License | Apache-2.0 |

The initial translation targets .NET 10. Version 0.17.0 identifies the source
baseline. This inventory defines the scope of compatibility. The package does
not include the upstream runtime. Paths in the tables are relative to
`sdk/typescript/src` unless otherwise specified. Plugin paths are relative to
`plugins/codex-security/mcp-app/src`. The reference guides are
[`docs/sdk.md`](https://github.com/openai/codex-security/blob/a843a8ccf00260c06a853838d94bee989088efaa/sdk/typescript/docs/sdk.md)
and [`docs/cli.md`](https://github.com/openai/codex-security/blob/a843a8ccf00260c06a853838d94bee989088efaa/sdk/typescript/docs/cli.md).

## December 30 sync through `a843a8cc`

Reviewed 30 commits from `44de0ad1` to `a843a8cc`
([`44de0ad1..a843a8cc`](https://github.com/openai/codex-security/compare/44de0ad136e7c81d4e08bab4adac85bb5f14793a...a843a8ccf00260c06a853838d94bee989088efaa)).
The package remains at 0.17.0. Signing, package layout and .NET service
registration are unchanged.

- Output and state directories reject malformed Unicode, controls and line
  separators. Windows path comparisons recognize drive and UNC device aliases
  while preserving the original paths for file access. .NET handles long paths
  directly. Ambiguous Windows file names are rejected.
- Local imports check the store and repository ID before report detection.
  IDs remain opaque and case-sensitive. Git checkout identity, remote matching,
  saved-scan lookup and SQLite transaction checks belong to the deferred workbench.
- Hosted streams return exit code 2 on disconnect. Input loss produces a
  JSON-RPC error when output remains available. Failed writes are not retried.
- Upstream MCP `info` now ignores client `config` and `c` arguments. Only the
  server's `CODEX_SECURITY_PROJECT_CONFIG` selects a file. The .NET CLI has no
  MCP server or session log export. Local `info` and `config` still honor
  `--config` and `-c` before the environment and automatic discovery.
- Provider isolation, Windows sandbox setup, session receipt retries, bulk
  inventory, saved patch recovery, publication and ecosystem version comparisons
  remain upstream responsibilities.

## December 30 sync through `44de0ad1`

Reviewed 83 commits after `4d94a682fa8ca001a28f2b342e2a9834b2ab9ecf`.
The package version and signing layout are unchanged.

- File imports accept strict UTF-8 and BOM-marked UTF-16 in either byte order.
  Snyk imports retain ordered, unique advisory IDs. Wiz imports validate
  repository claims and preserve explicit ports across JSON replay.
- Hosted scans check each selected path component for links before dispatch.
  Preparation reports `scope_alias` for links and `scope_missing` for absent paths.
- New CLI output and local records use owner-only permissions on Unix.
  Markdown shows distinct reproduction and reachability summaries once each.
- The new Apiiro reader, native dependency checks, interactive output, login,
  patch publication, workbench storage, and upstream packaging remain deferred.
  Shared source moves and internal usage tracking required no changes to the
  .NET registration, pricing or telemetry contracts.

## Translated SDK and CLI surfaces

| Upstream modules | .NET implementation | Scope and differences |
| --- | --- | --- |
| `index.ts`, `api.ts`, `result.ts` | `CodexSecurityClient`, `ScanOptions`, `ScanResult` | Factory, options, offline preflight, run, policy result, validation, remediation and local import. Task-based calls accept cancellation tokens. Regular execution delegates to an upstream process. |
| `contract.ts` and plugin `models.ts`, `contract-values.ts` | `Contracts.cs`, `ArtifactExporter.LoadAsync` | Scan records, target, producer, scope, manifest, findings v1, evidence and threat model. Typed core fields plus extension data and JSON values for variable structures. Manifest reads bind the findings ID and digest. Full plugin schema enforcement and historical recovery are deferred. |
| `errors.ts` | `CodexSecurityException` and derived types | Distinguishes configuration, targets, contracts, preparation and execution failures. The wrapper keeps child exit codes. Native plugin and login exceptions are outside this subset. |
| `project-config.ts`, `project-config-schema.ts`, `../schemas/project-config.schema.json` | `ProjectConfig.cs` | JSON, UTF-8 BOM support, duplicate and unknown key rejection, project validation settings, legacy exploitability alias, layer provenance, relative paths and native override merging. CLI explicit file, environment, nearest visible or hidden JSON file, then defaults. Automatic discovery is an addition to upstream explicit selection. YAML, legacy TOML and provider profile expansion are deferred. |
| `scan-settings.ts`, `scan-modes.ts`, `deep-config.ts` and plugin `deep-scan-settings.ts` | `ProjectScan`, `ScanSettings`, `DeepScanSettings` | Standard and deep modes, limits, defaults, owner hints, context, lead inputs, validation settings and thresholds. Deep fields merge separately. The downstream CLI owns budget enforcement. |
| `targets.ts`, `target-schema.ts`, `config-path.ts` | `ProjectScope`, `DiffTarget`, `WorkingTreeTarget`, `RepositoryPaths` | Repository, paths, ref and working-tree targets. Checks literal relative paths, selected paths, linked descendants and protected output directories. Git tracking, checkout cleanliness and diff ancestry remain host or upstream responsibilities. |
| `artifact-export.ts` and plugin `artifact-format.ts`, `report-findings.ts`, `findings-sarif.ts`, `findings-csv.ts`, `finding-csv-rows.ts` | `ArtifactExporter` | JSON, grouped SARIF 2.1.0 rules, stable sorting, URI quoting, fingerprints, CSV columns and spreadsheet escaping. Markdown threat model text is preserved. Findings Markdown and text summaries are local projections. No HTML, ServiceNow template, source-line hashes or historical archive projections. |
| `record.ts`, `deduplication/records.ts`, `deduplication/local.ts` | `RecordHash`, `Deduplication` | SHA-256 over compact, ordinal-key-sorted JSON with ordered arrays. Hashes identify local records. Numeric spelling and escaping can differ from JavaScript. Source and fingerprint group exact matches. Highest severity wins, then ordinal occurrence ID. Optional vector similarity returns candidates only. |
| `server/api.ts`, `server/storage.ts`, `server/embeddings.ts`, `external-findings-local.ts` | `IFindingsStore`, `LocalFindingsStore`, `IFindingEmbedder` | Repository-scoped JSON records with atomic create per item, repeatable inserts, digest checks and paging. Reimports with a new scan ID retain history. No SQLite migration, batch transactions, remote embeddings or persistent review groups. |
| `severity-rubric.ts`, `classify-severity.ts`, `classify-severity-records.ts` | `SeverityRubricSnapshot`, `SeverityRubric` | Exact UTF-8 snapshot digest and revision check. Local classification uses an explicit rule override, then numerical score, then existing severity. Default boundaries are 0.1, 4, 7 and 9. A CLI rubric is JSON with optional low, medium, high, critical and rules fields. No free-text rubric interpretation or remote retrieval. |
| `codeowners.ts`, `owner-evidence.ts`, `suggest-owners.ts` | `CodeOwners` | Reads .github, repository root, then docs. Supports anchored and directory patterns, wildcards, escaped spaces, email and team handles, ownerless rules and last match. Ranks by location count and retains rule evidence. No Git blame or author inference. |
| `component-plan.ts` | `ComponentPlanner` | Sorted inventory grouped by top-level directory, including a root-files group. Skips .git and links, applies literal exclusions, normalizes paths and rejects overlaps. Planning uses local filesystem contents including untracked files. |
| `security-policy.ts`, `security-policy-diff.ts`, `security-policy-cli.ts` | `SecurityPolicy` | Inclusive severity gate and unified Markdown diff. Uses occurrence pairing, longest ordered chain, three context lines and missing-newline markers. Draft generation, review and repository writes are deferred. |
| `cost.ts`, `cost-model.ts`, `token-prices.ts`, `usd.ts` | `ScanTokenUsage`, `TokenPrices`, `CostEstimator` | Decimal USD rates supplied by caller, separate cache read/write accounting and optional long-context upper bound. Unknown pricing returns null. No provider catalog, billing, account or live usage lookup. |
| `worker-progress.ts`, `scan-activity.ts`, `operation-telemetry.ts` | `ExecutionEvent`, `ScanProgress`, `ScanActivity`, `OperationTelemetryEvent` | Progress observers, usage measurements and journal event contracts. No background collection, persistence, replay aggregation or transmission. |
| `validation-provider.ts`, `validation-provider-report.ts` | `IValidationProvider`, `ValidationContext`, `ValidationReport` | Typed local report and provenance with occurrence binding. Vendor-specific provider, evidence and disposition workflows stay external. CLI file validation preserves the upstream JSON response. |
| `hosted-scan.ts`, `scan-executor.ts`, `../schemas/hosted-scan-v2.fixture.json` | `HostedScanInput`, `IScanExecutor`, `HostedArtifacts` | Version 2, frozen revision, scope, diff restrictions, rubric checks, single dispatch, receipt correlation and verification of IDs, revision, scope, manifest and indexed digests. Hosts write findings.json, report.md and scan-manifest.json under the requested output directory. |
| `hosted-remediation.ts`, `remediation.ts` | `HostedRemediationInput`, `IRemediationExecutor` | Version 1 patch or verify, sandbox request, frozen revision check before and after execution, one matching result, paths and evidence. The host enforces isolation and captures actual edits. |
| `host-protocol.ts`, `hosted-scan-protocol.ts`, `hosted-remediation-protocol.ts` | `HostedProtocol` | Single run per stream, execution.run, execution.progress, relayed progress, cancel, execution.cancel and terminal receipts. The prompt is a JSON task description for a host adapter. No bundled skill instructions, multi-request session or retry loop. |
| `cli.ts`, `cli-argument.ts`, `cli-help.ts`, `runtime.ts` | `CommandLine`, `Arguments`, `CodexSecurityCliRunner` | Noninteractive command subset documented by `./cs help`. Argument lists bypass shell interpolation. Separate stdout and stderr, process-tree cancellation, guarded local file output and recursion detection. |
| .NET integration | `Incursa.OpenAI.CodexSecurity.Extensions` | Optional options-based singleton registration with injectable executors, transport, validation, storage and embeddings following Incursa conventions. |

## Local report adapters

`ExternalFindings.Import` normalizes reports into a `FindingsDocument` for local
analysis. Unknown severities fall back to informational when no score is
available. Source severity and package hints are retained in the import
extension. A missing source location stays empty. If a file is known without a
line, the local projection uses line 1. These projections do not validate
eligibility for publication or reproduce upstream service identifiers.

| Upstream modules | Supported input |
| --- | --- |
| `findings-import.ts`, `import-scan.ts` | Native JSON finding, array, document or nested scan findings. Native CSV ingestion is deferred. |
| `external-import-contract.ts`, `external-import-models.ts`, `../schemas/external-findings.schema.json` | Source finding ID, evidence, package and rule details from item lists or request envelopes. Original evidence is retained. Service receipt and destination validation are deferred. |
| `sarif-leads.ts`, `scanner-import.ts` | SARIF 2.1.0 runs, rule references, score, tags, result properties, artifact indices, locations and partial fingerprints. General report ingestion preserves reported results without lead eligibility filtering. |
| `github-findings.ts`, `github-dependabot-findings.ts` | Exported code-scanning alerts with most recent instances, and dependency alerts with advisory, manifest and patched version fields. |
| `native-json-findings.ts`, `semgrep-findings.ts`, `opengrep-findings.ts` | Native code analysis results, ranges, metadata, weakness IDs and fixes. OpenGrep can be selected explicitly. Secret and supply-chain payloads require a different mapping. |
| `trivy-findings.ts`, `trivy-import.ts` | Results containing package vulnerabilities or misconfigurations. Operating system packages do not acquire repository source paths. |
| `snyk-findings.ts` | Open Source JSON project or project array with vulnerabilities. `extensions.import.advisoryIds` contains the source ID followed by CVE and GHSA aliases. For SARIF use the shared adapter. REST issue bundles are deferred. |
| `wiz-findings.ts`, `wiz-repository.ts` | Package vulnerabilities as records, arrays or GraphQL vulnerabilityFindings nodes. Native and normalized JSON evidence can supply `extensions.import.repositoryUrl`, including a retained CSV row. Workload paths remain outside source locations. Direct CSV, network and other asset classes are deferred. |

## Deferred upstream modules

- `patch-tui.tsx`, terminal renderers, dashboards, hooks, interactive login,
  credential management and shell completion.
- `bundled-plugin.ts`, plugin bootstrap, Node/Bun runtime scripts, native dependency
  inventory including lockfile resolution, lead investigation, deep discovery,
  multi-pass remediation, component scan scheduling and session recovery.
- `publish.ts`, `cloud-publish.ts`, `custom-publish.ts`, external publication,
  workbench history, service APIs, webhook delivery and issue tracker integrations.
- Live SaaS collectors, provider-specific validation clients, pricing feeds,
  authentication proxies and cloud storage. Other vendor readers, including
  Checkmarx, CrowdStrike, Inspector, Sonar, Tenable and Veracode, are deferred.
- Remote review, semantic deduplication adjudication, policy generation, archive
  restoration and complete schema generation from the upstream plugin.

The test suite uses synthetic reports, temporary directories, fake executors
and a local subprocess test. Release checks do not run authenticated scans,
apply remediation edits or contact external services.
