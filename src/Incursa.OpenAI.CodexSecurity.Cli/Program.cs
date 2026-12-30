// Copyright (c) Incursa
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

using System.Text.Json;

namespace Incursa.OpenAI.CodexSecurity.Cli;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (Environment.GetEnvironmentVariable("CODEX_SECURITY_DOTNET_CHILD") == "1")
        {
            Console.Error.WriteLine("Set CODEX_SECURITY_CLI to the separate upstream executable.");
            return 2;
        }

        using var cancel = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cancel.Cancel();
        };
        var client = new CodexSecurityClient(new() { CliPath = Environment.GetEnvironmentVariable("CODEX_SECURITY_CLI") ?? "codex-security" });
        return await new CommandLine(client).RunAsync(args, Console.Out, Console.Error, cancel.Token);
    }
}

public sealed class CommandLine(CodexSecurityClient client, TextReader? input = null)
{
    private const string Help = """
        codex-security / cs 0.17.0
        scan [REPO] [-c FILE] [--mode standard|deep] [--dry-run] [--fail-on-severity LEVEL]
                    [--path PATH | --diff BASE [--head HEAD] | --working-tree [--base REF]]
                    [--exclude-path PATH] [--output-dir DIR] [--max-cost USD] [--max-time MIN]
        scan --host | remediate --host
        config|info [REPO] [-c FILE]
        validate FILE [--repository REPO]
        remediate FILE [--repository REPO]
        export FILE|DIR [--format sarif|json|csv|md|summary] [--export-artifact threat-model]
        import FILE [--format native|external|sarif|github|dependabot|semgrep|opengrep|trivy|snyk|wiz]
                    [--store DIR --repository ID]
        classify FILE [--rubric FILE]
        owners FILE [--source-root REPO]
        components [REPO] [--exclude-path PATH]
        dedupe FILE
        policy evaluate FILE --fail-on-severity LEVEL
        policy diff BEFORE AFTER
        cost --input N --output-tokens N --input-rate USD --output-rate USD
             [--cached N --read-rate USD] [--writes N --write-rate USD]
        version | help
        Results go to stdout by default. Use --output FILE to create a new file.
        """;

    public async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken = default)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (args is ["scan", "--host"])
            {
                return await HostedProtocol.RunScanAsync(input ?? Console.In, output, cancellationToken: cancellationToken);
            }

            if (args is ["remediate" or "patch", "--host"])
            {
                return await HostedProtocol.RunRemediationAsync(input ?? Console.In, output, cancellationToken: cancellationToken);
            }

            var parsed = new Arguments(args);
            var (text, code) = await ExecuteAsync(parsed, cancellationToken);
            if (parsed["output"] is { } path && path != "-")
            {
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                await using var file = new FileStream(path, options);
                await using var writer = new StreamWriter(file);
                await writer.WriteAsync(text.AsMemory(), cancellationToken);
            }
            else
            {
                await output.WriteAsync(text.AsMemory(), cancellationToken);
            }

            return code;
        }
        catch (OperationCanceledException)
        {
            return 130;
        }
        catch (Exception ex) when (ex is CodexSecurityException or ArgumentException or IOException or UnauthorizedAccessException
            or JsonException or FormatException or OverflowException or NotSupportedException)
        {
            await error.WriteLineAsync(ex.Message);
            return ex is ExecutionException { ExitCode: 130 or 143 } execution ? execution.ExitCode.Value : 2;
        }
    }

    private async Task<(string Text, int Code)> ExecuteAsync(Arguments args, CancellationToken token)
    {
        static (string, int) Json<T>(T value, int code = 0) => (SecurityJson.Serialize(value) + "\n", code);

        var repository = args["repository"] ?? Environment.CurrentDirectory;
        switch (args.Command)
        {
            case "help":
                return (Help + "\n", 0);
            case "version":
                return args.Has("json") ? Json(new { version = CodexSecurityClient.Version }) : (CodexSecurityClient.Version + "\n", 0);
            case "config":
            case "scan" when args.Has("dry-run"):
                return Json(await client.PreflightAsync(args.Scan(), token));
            case "scan":
                var (result, decision) = await client.RunWithPolicyAsync(args.Scan(), token);
                return Json(result, decision.Passed ? 0 : 1);
            case "validate":
                return Json(await client.ValidateFileAsync(repository, args.File(), token));
            case "remediate":
                var patched = await client.RemediateAsync(repository, args.File(), token);
                var status = patched.Patches.Any(p => p.Status == PatchStatus.Failed) ? 2 : patched.Patches.Any(p => p.Status == PatchStatus.Blocked) ? 1 : 0;
                return Json(patched, status);
            case "components":
                return Json(ComponentPlanner.PlanComponents(args.Position(0) ?? repository, args.Paths("exclude-path")));
            case "cost":
                var usage = new ScanTokenUsage(args.Tokens("input"), args.Tokens("output-tokens"), args.Tokens("cached", 0), args.Tokens("writes", 0));
                var price = args.Rate("input-rate");
                var rates = new TokenPrices(price, args.Rate("read-rate", price), args.Rate("write-rate", price), args.Rate("output-rate"));
                return Json(CostEstimator.EstimateScanCost(usage, new(rates)));
            case "import":
                var store = args["store"] is { } directory ? new LocalFindingsStore(directory) : null;
                var repositoryId = store == null ? null : args.Require("repository");
                var imported = await ExternalFindings.ImportFileAsync(args.File(), args.Choice("format", ImportFormat.Auto), token);
                if (store != null)
                {
                    await store.InsertAsync(repositoryId!, imported, token);
                }

                return Json(imported);
            case "export":
                var saved = await ReadAsync(args.File(), token);
                var formatKey = args.Has("export-format") ? "export-format" : "format";
                if (args["export-artifact"] == "threat-model")
                {
                    if (args.Choice(formatKey, ArtifactFormat.Markdown) != ArtifactFormat.Markdown)
                    {
                        throw new ConfigurationException("Threat models require Markdown.");
                    }

                    return (ArtifactExporter.ExportThreatModel(saved), 0);
                }

                if (args["export-artifact"] is not (null or "findings"))
                {
                    throw new ConfigurationException("Unknown artifact.");
                }

                return (ArtifactExporter.ExportArtifact(saved, args.Choice(formatKey, ArtifactFormat.Sarif)), 0);
            case "policy" when args.Position(0) == "diff":
                return (SecurityPolicy.Diff(await File.ReadAllTextAsync(args.File(1), token),
                    await File.ReadAllTextAsync(args.File(2), token), Path.GetFileName(args.File(2))), 0);
            case "policy" when args.Position(0) == "evaluate":
                args.Require("fail-on-severity");
                var policy = new SecurityPolicy(args.Choice("fail-on-severity", SeverityLevel.High));
                var evaluation = policy.Evaluate((await ReadAsync(args.File(1), token)).Findings.Findings);
                return Json(evaluation, evaluation.Passed ? 0 : 1);
            case "classify":
                var rubric = args["rubric"] is { } file ? SecurityJson.Deserialize<SeverityRubric>(await File.ReadAllTextAsync(file, token)) : new();
                return Json((await ReadAsync(args.File(), token)).Findings.Findings.Select(rubric.ClassifySeverity));
            case "owners":
                var owners = CodeOwners.Load(args["source-root"] ?? repository);
                return Json(owners.SuggestOwners((await ReadAsync(args.File(), token)).Findings.Findings));
            case "dedupe":
                return Json(Deduplication.DeduplicateRecords((await ReadAsync(args.File(), token)).Findings.Findings));
            default:
                throw new ConfigurationException("Expected policy evaluate or policy diff.");
        }
    }

    private static async Task<ScanResult> ReadAsync(string path, CancellationToken cancellationToken)
    {
        if (Directory.Exists(path))
        {
            return await ArtifactExporter.LoadAsync(path, cancellationToken);
        }

        return new(await ExternalFindings.ImportFileAsync(path, cancellationToken: cancellationToken));
    }
}
