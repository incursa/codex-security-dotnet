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

using System.Globalization;
using System.Text.Json;

namespace Incursa.OpenAI.CodexSecurity;

public sealed record CodexSecurityClientOptions
{
    public string CliPath { get; set; } = "codex-security";
    public string PluginRoot { get; set; } = string.Empty;
    public string PluginVersion { get; set; } = "external";
    public ICodexSecurityCliRunner? CliRunner { get; set; }
    public IScanExecutor? ScanExecutor { get; set; }
    public IRemediationExecutor? RemediationExecutor { get; set; }
    public IValidationProvider? ValidationProvider { get; set; }
    public IFindingsStore? FindingsStore { get; set; }
    public IFindingEmbedder? FindingEmbedder { get; set; }
    public Func<string, CancellationToken, Task<string>> ReadRevisionAsync { get; set; } = CodexSecurityCliRunner.ReadRevisionAsync;
}

public sealed record ScanOptions(string Repository, string? ConfigFile = null, ProjectConfig? Overrides = null);

public sealed partial class CodexSecurityClient
{
    public const string Version = "0.17.0";

    private readonly CodexSecurityClientOptions options;
    private readonly ICodexSecurityCliRunner runner;

    public CodexSecurityClient(CodexSecurityClientOptions? options = null)
    {
        this.options = options == null ? new() : options with { };
        runner = this.options.CliRunner ?? new CodexSecurityCliRunner();
    }

    public static CodexSecurityClient CreateSecurity(CodexSecurityClientOptions? options = null) => new(options);

    public async Task<ResolvedProjectConfig> PreflightAsync(ScanOptions scan, CancellationToken cancellationToken = default)
    {
        var repository = RepositoryPaths.Root(scan.Repository);
        var config = await ProjectConfiguration.LoadProjectConfigAsync(scan.ConfigFile, repository, scan.Overrides, cancellationToken);
        var settings = config.Options;
        if (settings.OutputDir != null)
        {
            RepositoryPaths.CheckOutput(repository, settings.OutputDir);
        }

        foreach (var path in settings.Target.Paths ?? [])
        {
            RepositoryPaths.Existing(repository, path);
        }

        return config;
    }

    public async Task<ScanResult> RunAsync(ScanOptions scan, CancellationToken cancellationToken = default) =>
        (await RunWithPolicyAsync(scan, cancellationToken)).Result;

    public async Task<(ScanResult Result, PolicyResult Policy)> RunWithPolicyAsync(ScanOptions scan,
        CancellationToken cancellationToken = default)
    {
        var repository = RepositoryPaths.Root(scan.Repository);
        var config = await PreflightAsync(scan, cancellationToken);
        var settings = config.Options;
        var arguments = new List<string> { "scan", repository, "--json" };
        if (config.ProjectConfig.Path is { } file)
        {
            arguments.AddRange(["-c", file]);
        }

        AddScanArguments(arguments, settings, scan.Overrides);
        var result = await InvokeAsync<ScanResult>(repository, arguments, settings.FailureSeverity != null, cancellationToken);
        result.Findings.Validate();
        if (result.Manifest is { } manifest && (manifest.Scan.Id != result.Findings.ScanId || manifest.Scan.Status != "completed"))
        {
            throw new ExecutionException("Scan did not complete or returned inconsistent identifiers.");
        }

        if (options.FindingsStore != null)
        {
            await options.FindingsStore.InsertAsync(repository, result.Findings, cancellationToken);
        }

        return (result, new SecurityPolicy(settings.FailureSeverity).Evaluate(result.Findings.Findings));
    }

    public async Task<ValidationReport> ValidateAsync(ValidationContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        context.Finding.Validate();
        var provider = options.ValidationProvider ?? throw new ConfigurationException("An IValidationProvider is required for typed validation.");
        var report = await provider.ValidateAsync(context, cancellationToken);
        if (report.Id != context.Finding.OccurrenceId || string.IsNullOrWhiteSpace(report.Report) || !Enum.IsDefined(report.Disposition))
        {
            throw new ContractValidationException("Invalid validation report or occurrence identifier.");
        }

        return report;
    }

    public Task<JsonElement> ValidateFileAsync(string repository, string path, CancellationToken cancellationToken = default) =>
        InvokeAsync<JsonElement>(RepositoryPaths.Root(repository), ["validate", Path.GetFullPath(path), "--format", "json"], false, cancellationToken);

    public async Task<PatchResult> RemediateAsync(string repository, string path, CancellationToken cancellationToken = default)
    {
        var result = await InvokeAsync<PatchResult>(RepositoryPaths.Root(repository), ["patch", Path.GetFullPath(path), "--json"], true, cancellationToken);
        if (result.Patches.Count == 0)
        {
            throw new ContractValidationException("Expected a patch result.");
        }

        foreach (var patch in result.Patches)
        {
            if (string.IsNullOrWhiteSpace(patch?.OccurrenceId))
            {
                throw new ContractValidationException("Missing patch occurrence identifier.");
            }

            ValidatePatch(patch);
        }

        return result;
    }

    public async Task<FindingsDocument> ImportAsync(string json, ImportFormat format = ImportFormat.Auto,
        string? repositoryId = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (repositoryId == null)
        {
            return ExternalFindings.Import(json, format);
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(repositoryId);
        var store = options.FindingsStore ?? throw new ConfigurationException("A findings store is required to persist imports.");
        var document = ExternalFindings.Import(json, format);
        await store.InsertAsync(repositoryId, document, cancellationToken);

        return document;
    }

    public Task<IReadOnlyList<Finding>> FindPotentialDuplicatesAsync(Finding query, IEnumerable<Finding> candidates,
        double threshold = 0.95, CancellationToken cancellationToken = default) =>
        Deduplication.FindPotentialDuplicatesAsync(query, candidates,
            options.FindingEmbedder ?? throw new ConfigurationException("An IFindingEmbedder is required."), threshold, cancellationToken);

    private static void AddScanArguments(List<string> args, ScanSettings settings, ProjectConfig? overrides)
    {
        void Add(string name, object? value)
        {
            if (value != null)
            {
                args.Add(name);
                args.Add(Convert.ToString(value, CultureInfo.InvariantCulture)!);
            }
        }

        Add("--mode", settings.Mode.ToString().ToLowerInvariant());
        Add("--auth", settings.Auth == ScanAuthMode.ApiKey ? "api-key" : settings.Auth.ToString().ToLowerInvariant());
        Add("--output-dir", settings.OutputDir);
        Add("--fail-on-severity", settings.FailureSeverity?.ToString().ToLowerInvariant());
        Add("--max-cost", settings.MaxCostUsd);
        Add("--max-time", settings.MaxTimeMinutes);
        Add("--scan-prompt-file", settings.ScanPromptFile);
        Add("--validation-prompt-file", settings.ValidationPromptFile);
        if (settings.OwnerSuggestions)
        {
            args.Add("--owner-suggestions");
        }

        if (settings.Target.Diff is { } diff)
        {
            Add("--diff", diff.Base);
            Add("--head", diff.Head);
        }
        else if (settings.Target.WorkingTree is { } tree)
        {
            args.Add("--working-tree");
            Add("--base", tree.Base);
        }
        else if (settings.Target.Paths is { } paths && !paths.Contains("."))
        {
            foreach (var path in paths)
            {
                Add("--path", path);
            }
        }

        foreach (var path in settings.ExcludePaths)
        {
            Add("--exclude-path", path);
        }

        foreach (var path in settings.KnowledgeBasePaths)
        {
            Add("--knowledge-base", path);
        }

        if (overrides?.Scan is { } scan)
        {
            Add("--workers", scan.Deep?.Workers);
            Add("--subagents", scan.Deep?.SubagentsPerWorker);
            Add("--max-discovery-runs", scan.Deep?.MaxDiscoveryRuns);
            Add("--stop-after-no-new", scan.Deep?.StopAfterNoNew);
            Add("--lead-workers", scan.LeadWorkers);
            Add("--on-lead-resolution-failure", scan.OnLeadResolutionFailure);
            Add("--cyber-access-program", scan.CyberAccessProgram);
            foreach (var source in scan.Inputs ?? [])
            {
                if (source == "dependencies")
                {
                    args.Add("--include-dependencies");
                }
                else
                {
                    Add("--leads", source);
                }
            }
        }

        if (overrides?.Codex != null)
        {
            foreach (var (key, value) in overrides.Codex)
            {
                Add("--codex", $"{key}={value?.ToJsonString() ?? "null"}");
            }
        }
    }

    private async Task<T> InvokeAsync<T>(string directory, IReadOnlyList<string> args, bool acceptPolicyExit, CancellationToken cancellationToken)
    {
        var result = await runner.RunAsync(new(options.CliPath, args, directory), cancellationToken);
        if (result.ExitCode != 0 && !(acceptPolicyExit && result.ExitCode == 1))
        {
            throw new ExecutionException($"CLI exited with code {result.ExitCode}. {result.StandardError.Trim()}", result.ExitCode);
        }

        try
        {
            return SecurityJson.Deserialize<T>(result.StandardOutput);
        }
        catch (JsonException ex)
        {
            throw new ContractValidationException("CLI returned an invalid JSON response.", ex);
        }
    }
}
