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

using System.Diagnostics;
using System.Text.Json;
using Incursa.OpenAI.CodexSecurity.Cli;
using Incursa.OpenAI.CodexSecurity.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Incursa.OpenAI.CodexSecurity.Tests;

public sealed class ClientTests
{
    [Fact]
    public async Task ResolvesOptionsAndInjectedServicesOnce()
    {
        using var files = new Workspace();
        var services = new ServiceCollection();
        var fake = new Transport();
        services.AddSingleton<ICodexSecurityCliRunner>(fake);
        services.AddSingleton<IValidationProvider>(fake);
        services.AddSingleton<IFindingsStore>(new LocalFindingsStore(files.Root));
        services.AddCodexSecurity(o => o.CliPath = "custom").AddCodexSecurity();
        using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<CodexSecurityClient>();
        Assert.Same(client, provider.GetRequiredService<CodexSecurityClient>());
        Assert.Equal("custom", provider.GetRequiredService<IOptions<CodexSecurityClientOptions>>().Value.CliPath);
        await client.RunAsync(new(files.Root));
        Assert.Equal("custom", fake.Last!.Executable);
        Assert.Single(await provider.GetRequiredService<IFindingsStore>().ListAsync(files.Root));
        var report = await client.ValidateAsync(new(files.Root, Workspace.Sample));
        Assert.Equal(ValidationDisposition.Deferred, report.Disposition);
        fake.WrongId = true;
        await Assert.ThrowsAsync<ContractValidationException>(() => client.ValidateAsync(new(files.Root, Workspace.Sample)));
    }

    [Fact]
    public async Task InvokesCliWithSeparateArgumentsAndPersistsScanPolicyFailure()
    {
        using var files = new Workspace();
        files.Write("folder with spaces/a.cs");
        var fake = new Transport { Exit = 1 };
        var cli = new CommandLine(new(new() { CliRunner = fake }));
        var output = new StringWriter();
        var error = new StringWriter();
        var code = await cli.RunAsync(["scan", files.Root, "--path", "folder with spaces", "--fail-on-severity=high", "--json"], output, error);
        Assert.Equal(1, code);
        Assert.Empty(error.ToString());
        Assert.Contains("folder with spaces", fake.Last!.Arguments);
        Assert.Contains("--json", fake.Last.Arguments);
        Assert.Equal(files.Root, fake.Last.WorkingDirectory);
        Assert.Equal("scan", SecurityJson.Deserialize<ScanResult>(output.ToString()).Findings.ScanId);
    }

    [Fact]
    public async Task HandlesProcessExitMalformedJsonAndCancellation()
    {
        using var files = new Workspace();
        var fake = new Transport { Exit = 2 };
        var client = CodexSecurityClient.CreateSecurity(new() { CliRunner = fake });
        var error = await Assert.ThrowsAsync<ExecutionException>(() => client.RunAsync(new(files.Root)));
        Assert.Equal(2, error.ExitCode);
        fake.Exit = 0;
        fake.Output = "not json";
        await Assert.ThrowsAsync<ContractValidationException>(() => client.RunAsync(new(files.Root)));
        var cli = new CommandLine(client);
        Assert.Equal(130, await cli.RunAsync(["version"], TextWriter.Null, TextWriter.Null, new(true)));
    }

    [Fact]
    public async Task LaunchesLocalSubprocessWithoutAShell()
    {
        var runner = new CodexSecurityCliRunner();
        var invocation = new CliInvocation(DotnetHost(), ["--version"], Environment.CurrentDirectory);
        var result = await runner.RunAsync(invocation);
        Assert.Equal(0, result.ExitCode);
        Assert.False(string.IsNullOrWhiteSpace(result.StandardOutput));
        await Assert.ThrowsAsync<ExecutionException>(() => runner.RunAsync(invocation with { Executable = "missing-local-executable-732" }));
        await Assert.ThrowsAsync<OperationCanceledException>(() => runner.RunAsync(invocation, new(true)));
    }

    [Theory]
    [InlineData("--config")]
    [InlineData("-c")]
    [InlineData(null)]
    public async Task LocalInfoSelectsExplicitFileBeforeEnvironmentAndDiscovery(string? flag)
    {
        using var files = new Workspace();
        files.Write("codex-security.json", "invalid");
        var environment = files.Write("environment.json", "{}");
        var selected = files.Write("selected.json", "{}");
        var start = new ProcessStartInfo(DotnetHost())
        {
            WorkingDirectory = files.Root,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            ArgumentList = { typeof(CommandLine).Assembly.Location, "info", "--json" },
        };
        start.Environment["CODEX_SECURITY_PROJECT_CONFIG"] = environment;
        start.Environment.Remove("CODEX_SECURITY_DOTNET_CHILD");
        if (flag != null)
        {
            start.ArgumentList.Add(flag);
            start.ArgumentList.Add(selected);
        }

        using var process = Process.Start(start)!;
        var text = await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.Equal(0, process.ExitCode);
        var config = SecurityJson.Deserialize<JsonElement>(text).GetProperty("projectConfig");
        Assert.Equal(flag == null ? environment : selected, config.GetProperty("path").GetString());
    }

    [Fact]
    public async Task ChecksStoreAndRepositoryBeforeDetectingImportFormat()
    {
        var client = new CodexSecurityClient();
        await Assert.ThrowsAsync<ConfigurationException>(() => client.ImportAsync("invalid", repositoryId: "project"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ImportAsync("invalid", repositoryId: " "));
        var report = SecurityJson.Serialize(Workspace.Document);
        Assert.Equal("scan", (await client.ImportAsync(report)).ScanId);

        using var files = new Workspace();
        var store = new LocalFindingsStore(files.Root);
        var configured = new CodexSecurityClient(new() { FindingsStore = store });
        await configured.ImportAsync(report, repositoryId: "project");
        Assert.Single(await store.ListAsync("project"));
    }

    [Fact]
    public async Task ValidatesLocalImportDestinationBeforeReadingReport()
    {
        using var files = new Workspace();
        var store = Path.Combine(files.Root, "store");
        var report = Path.Combine(files.Root, "report.json");
        var error = new StringWriter();
        var cli = new CommandLine(new());
        Assert.Equal(2, await cli.RunAsync(["import", report, "--store", store], TextWriter.Null, error));
        Assert.Contains("--repository", error.ToString());
        Assert.False(Directory.Exists(store));

        files.Write("report.json", SecurityJson.Serialize(Workspace.Document));
        Assert.Equal(0, await cli.RunAsync(["import", report, "--store", store, "--repository", "Org/Project"], TextWriter.Null, error));
        var records = new LocalFindingsStore(store);
        Assert.Single(await records.ListAsync("Org/Project"));
        Assert.Empty(await records.ListAsync("org/project"));
    }

    [Theory]
    [InlineData("help", "scan")]
    [InlineData("--version", "0.17.0")]
    [InlineData("cost --input 100 --output-tokens 200 --input-rate 1 --output-rate 2", "0.0005")]
    public async Task PrintsCommandOutput(string args, string expected)
    {
        var output = new StringWriter();
        Assert.Equal(0, await new CommandLine(new()).RunAsync(args.Split(' '), output, TextWriter.Null));
        Assert.Contains(expected, output.ToString());
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("--mcp")]
    [InlineData("info --mcp -c local.json")]
    [InlineData("scan --mode fast --dry-run")]
    [InlineData("scan --mode")]
    [InlineData("scan --dry-run --head HEAD")]
    [InlineData("scan --path a --diff b --dry-run")]
    [InlineData("scan --mode deep --mode standard")]
    [InlineData("cost --input -4")]
    [InlineData("version --wat")]
    [InlineData("import")]
    [InlineData("owners missing.invalid")]
    [InlineData("policy diff")]
    public async Task InvalidArgumentsReturnTwo(string args)
    {
        var error = new StringWriter();
        Assert.Equal(2, await new CommandLine(new()).RunAsync(args.Split(' '), TextWriter.Null, error));
        Assert.NotEmpty(error.ToString());
    }

    [Theory]
    [InlineData("dedupe", "representative")]
    [InlineData("classify", "existing-severity")]
    [InlineData("suggest-owners", "abstained")]
    [InlineData("export", "2.1.0")]
    [InlineData("import", "codex-security.findings")]
    public async Task DispatchesFileCommands(string command, string expected)
    {
        using var files = new Workspace();
        var path = files.Write("input.json", SecurityJson.Serialize(Workspace.Document));
        var output = new StringWriter();
        var args = new List<string> { command, path };
        if (command == "suggest-owners")
        {
            args.AddRange(["--source-root", files.Root]);
        }

        Assert.Equal(0, await new CommandLine(new()).RunAsync(args.ToArray(), output, TextWriter.Null));
        Assert.Contains(expected, output.ToString());
    }

    [Fact]
    public async Task DryRunAndLocalCommandsDoNotInvokeRunner()
    {
        using var files = new Workspace();
        var path = files.Write("findings.json", SecurityJson.Serialize(Workspace.Document));
        var fake = new Transport();
        var cli = new CommandLine(new(new() { CliRunner = fake }));
        var output = new StringWriter();
        Assert.Equal(0, await cli.RunAsync(["scan", files.Root, "--dry-run", "--mode=deep"], output, TextWriter.Null));
        Assert.Contains("deep", output.ToString());
        Assert.Equal(0, await cli.RunAsync(["config", files.Root], output, TextWriter.Null));
        Assert.Equal(0, await cli.RunAsync(["components", files.Root], output, TextWriter.Null));
        Assert.Equal(1, await cli.RunAsync(["policy", "evaluate", path, "--fail-on-severity", "high"], output, TextWriter.Null));
        var destination = Path.Combine(files.Root, "report.csv");
        string[] export = ["export", files.Root, "--format=csv", "-o", destination];
        Assert.Equal(0, await cli.RunAsync(export, output, TextWriter.Null));
        Assert.Equal(2, await cli.RunAsync(export, output, TextWriter.Null));
        Assert.Contains("occurrence_id", await File.ReadAllTextAsync(destination));
        Assert.Null(fake.Last);
    }

    [Fact]
    public async Task DelegatesValidationAndBlockedPatches()
    {
        using var files = new Workspace();
        var path = files.Write("finding.md");
        var fake = new Transport { Output = """{"items":[]}""" };
        var cli = new CommandLine(new(new() { CliRunner = fake }));
        Assert.Equal(0, await cli.RunAsync(["validate", path], TextWriter.Null, TextWriter.Null));
        Assert.Equal("validate", fake.Last!.Arguments[0]);
        fake.Output = """{"patches":[{"occurrenceId":"F","status":"blocked","reason":"missing","files":[]}]}""";
        fake.Exit = 1;
        Assert.Equal(1, await cli.RunAsync(["remediate", path], TextWriter.Null, TextWriter.Null));
        Assert.Equal("patch", fake.Last.Arguments[0]);
    }

    private static string DotnetHost()
    {
        var directory = System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory();
        return Path.GetFullPath(Path.Combine(directory, "..", "..", "..", OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet"));
    }

    private sealed class Transport : ICodexSecurityCliRunner, IValidationProvider
    {
        public string Output { get; set; } = SecurityJson.Serialize(new ScanResult(Workspace.Document));
        public bool WrongId { get; set; }
        public int Exit { get; set; }
        public CliInvocation? Last { get; private set; }

        public Task<CliResult> RunAsync(CliInvocation invocation, CancellationToken cancellationToken)
        {
            Last = invocation;
            return Task.FromResult(new CliResult(Exit, Output, "diagnostic"));
        }

        public Task<ValidationReport> ValidateAsync(ValidationContext context, CancellationToken cancellationToken) =>
            Task.FromResult(new ValidationReport(WrongId ? "wrong" : context.Finding.OccurrenceId, ValidationDisposition.Deferred, "pending"));
    }
}
