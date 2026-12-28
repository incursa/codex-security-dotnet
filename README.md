# Incursa.OpenAI.CodexSecurity

An initial .NET 10 translation of [OpenAI Codex Security](https://github.com/openai/codex-security),
pinned to `@openai/codex-security` 0.17.0. Import existing reports, evaluate a
severity policy, suggest owners and export review artifacts locally. Run a
scan through a separately installed upstream CLI or provide a hosted executor.

The [upstream inventory](docs/upstream-baseline.md) describes compatibility,
.NET-specific behavior and deferred modules. This is an independent Incursa project.

## Build and test

Use the .NET 10 SDK. The pinned SDK feature band rolls forward to 10.0.405.
For a user-local installation, add `$HOME/.dotnet` to `PATH` before building.
After NuGet restore, the complete test suite runs offline with temporary files
and local transports. It requires no service credentials.

```sh
dotnet restore Incursa.OpenAI.CodexSecurity.slnx --configfile NuGet.config
dotnet build -c Release --no-restore
dotnet test -c Release --no-build
./cs help
```

See [NuGet release qualification](https://github.com/incursa/codex-security-dotnet/blob/main/docs/release-process.md) for package and consumer checks.

| Project | Purpose |
| --- | --- |
| [Core](src/Incursa.OpenAI.CodexSecurity) | Client, contracts, importers, exports, local analysis, storage and hosted protocols |
| [Extensions](src/Incursa.OpenAI.CodexSecurity.Extensions) | Optional dependency injection and options |
| [CLI](src/Incursa.OpenAI.CodexSecurity.Cli) | Command host and testable dispatcher |
| [Tests](tests/Incursa.OpenAI.CodexSecurity.Tests) | Offline xUnit tests |

## SDK quickstart

Reference `src/Incursa.OpenAI.CodexSecurity/Incursa.OpenAI.CodexSecurity.csproj`
from a .NET 10 project. This example accepts a scanner report filename as the
first argument. A repository ID scopes stored findings independently of filenames.

```csharp
using Incursa.OpenAI.CodexSecurity;

var store = new LocalFindingsStore("../security-records");
var client = CodexSecurityClient.CreateSecurity(new() { FindingsStore = store });
var document = await client.ImportAsync(
    await File.ReadAllTextAsync(args[0]), repositoryId: "payments");

var decision = new SecurityPolicy(SeverityLevel.High).Evaluate(document.Findings);
var sarif = ArtifactExporter.ExportArtifact(document, ArtifactFormat.Sarif);
await File.WriteAllTextAsync("../payments.sarif", sarif);
return decision.Passed ? 0 : 1;
```

Use `SecurityJson.Serialize` and `SecurityJson.Deserialize<T>` for the SDK wire
contracts. Use `ProjectConfiguration.LoadProjectConfigAsync` for snake_case
project files. `PreflightAsync(new ScanOptions("."))` resolves the configuration
and checks local paths without launching a scan.

## Dependency injection

Reference the Extensions project and supply a DI container such as
`Microsoft.Extensions.DependencyInjection`.

```csharp
using Incursa.OpenAI.CodexSecurity;
using Incursa.OpenAI.CodexSecurity.Extensions;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddSingleton<IFindingsStore>(new LocalFindingsStore("../security-records"));
services.AddCodexSecurity(options => options.CliPath = "/opt/tools/codex-security");
using var provider = services.BuildServiceProvider();
var client = provider.GetRequiredService<CodexSecurityClient>();
var preview = await client.PreflightAsync(new ScanOptions("."));
Console.WriteLine(SecurityJson.Serialize(preview.Options));
```

The singleton client accepts registrations for `ICodexSecurityCliRunner`,
`IScanExecutor`, `IRemediationExecutor`, `IValidationProvider`, `IFindingsStore`
and `IFindingEmbedder`. Values assigned directly on the options take priority.

## CLI quickstart

`./cs` is the local POSIX launcher for the Release build. On other platforms use
`dotnet run -c Release --no-build --project src/Incursa.OpenAI.CodexSecurity.Cli -- help`.
The .NET tool command is `codex-security`. The examples below work offline.

```sh
./cs version
./cs config .
./cs scan . --path src --dry-run --json
./cs components . --exclude-path tests
./cs cost --input 1000 --cached 250 --output-tokens 100 --input-rate 2 --read-rate 1 --output-rate 8

printf '%s\n' '{"results":[{"check_id":"access","path":"src/example.cs","start":{"line":12},"extra":{"severity":"WARNING","message":"Review access"}}]}' > example.json
./cs import example.json --format semgrep --output findings.json
./cs classify findings.json
./cs owners findings.json --source-root .
./cs dedupe findings.json
./cs export findings.json --format summary
./cs export findings.json --format sarif --output results.sarif
./cs policy evaluate findings.json --fail-on-severity high
```

Command output goes to stdout. `--output` creates a new file and refuses to
overwrite existing files. `export` also accepts a scan directory with
`findings.json`. Use `--export-artifact threat-model --format md` for a saved
threat model. `policy diff BEFORE AFTER` prints a unified diff. Cost rates are
USD per million tokens. Include cached and written tokens in the input total.

Exit code 0 means success, 1 means a policy violation or blocked patch, and 2
means invalid input or execution failure. Cancellation returns 130. The wrapper
also propagates a child termination code of 143. Hosted commands use 1 for a
noncompleted terminal result and 2 for invalid setup.

### Project configuration

Use a trusted JSON project file. The CLI accepts `-c FILE` or
`CODEX_SECURITY_PROJECT_CONFIG` in that order. Without either, discovery starts
at the selected directory and stops after checking the nearest Git root. In
each directory `codex-security.json` wins over `.codex-security.json`. Explicit
options override the selected file, followed by built-in defaults. Files are
never combined across directories. This discovery behavior is a .NET addition.

```json
{
  "scan": {
    "mode": "standard",
    "scope": { "paths": ["src"] },
    "exclude_paths": ["src/generated"]
  },
  "policy": { "fail_on_severity": "high" },
  "output": { "directory": "../security-results" }
}
```

Scope and exclusions are repository-relative. Context files and output paths
in a project are relative to its directory. Place scan output outside the
repository and enclosing worktrees. Review discovered files before execution.
Their settings can be passed to the upstream process. Configuration output and
persisted reports can contain sensitive information.

### Execution boundaries

For `scan` without `--dry-run`, `validate FILE` and `remediate FILE`, set
`CODEX_SECURITY_CLI` to the absolute path of the separate upstream executable
if it is not already first on PATH. Use `CodexSecurityClientOptions.CliPath`
from the SDK. The child inherits the process environment and can use its
configured credentials, connect to services or change files during patching.
The .NET launcher detects accidental recursion.

For hosted workflows call `RunHostedScanAsync` or `RunHostedRemediationAsync`.
Alternatively use `scan --host` or `remediate --host` over newline-delimited
JSON-RPC on standard input and output. Supply a checkout at the frozen commit.
The host controls process isolation, plugin paths, execution, persistence and
retry decisions. Verification requests require a read-only sandbox. A completed
execution may still have a blocked patch or inconclusive verdict.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
