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

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Incursa.OpenAI.CodexSecurity;

public sealed record DiffTarget(string Base, string Head = "HEAD");

public sealed record WorkingTreeTarget(string Base = "HEAD");

public sealed record ProjectScope(IReadOnlyList<string>? Paths = null, DiffTarget? Diff = null, WorkingTreeTarget? WorkingTree = null);

public sealed record DeepScanSettings(int? Workers = null, int? SubagentsPerWorker = null, int? StopAfterNoNew = null,
    int? StopAfterConsecutiveErrors = null, int? MaxDiscoveryRuns = null, decimal? MaxTimeHours = null);

public sealed record ContinuumSettings(string EnvironmentId, string? AwsProfile = null, string? AwsRegion = null,
    bool? IncludeLocalValidation = null, decimal? WaitMinutes = null, string? ConsoleBaseUrl = null);

public sealed record TenzaiSettings(string TargetUrl, string ApplicationId, decimal? WaitMinutes = null, string? ConsoleBaseUrl = null);

public sealed record ValidationProviderSettings(string? Provider = null, ContinuumSettings? Continuum = null, TenzaiSettings? Tenzai = null);

public sealed record ValidationScope(string? Instructions = null, IReadOnlyList<string>? ExcludePaths = null);

public sealed record ValidationEvidenceSource(string Server, string Instructions);

public sealed record StackAnalyzer(string? Input = null);

public sealed record RepositoryAnalyzer;

public sealed record ValidationAnalyzers(RepositoryAnalyzer? Repository = null, StackAnalyzer? Stacks = null);

public sealed record ProjectValidation(ValidationScope? Scope = null, ValidationAnalyzers? Analyzers = null,
    IReadOnlyList<ValidationEvidenceSource>? EvidenceSources = null);

public sealed record ProjectScan(
    ScanMode? Mode = null,
    ProjectScope? Scope = null,
    IReadOnlyList<string>? ExcludePaths = null,
    IReadOnlyList<string>? KnowledgeBase = null,
    string? InstructionsFile = null,
    string? ValidationFile = null,
    ValidationProviderSettings? Validation = null,
    DeepScanSettings? Deep = null,
    decimal? MaxTimeMinutes = null,
    bool? OwnerSuggestions = null,
    IReadOnlyList<string>? Inputs = null,
    int? LeadWorkers = null,
    string? OnLeadResolutionFailure = null,
    string? CyberAccessProgram = null);

public sealed record ProjectLimits(decimal? MaxCostUsdPerScan = null);

public sealed record ProjectOutput(string? Directory = null);

public sealed record ProjectConfig(
    ScanAuthMode? Auth = null,
    ProjectScan? Scan = null,
    ProjectLimits? Limits = null,
    SecurityPolicy? Policy = null,
    ProjectOutput? Output = null,
    JsonObject? Codex = null,
    ProjectValidation? Validation = null,
    ProjectValidation? Exploitability = null,
    [property: JsonPropertyName("$schema")] string? Schema = null);

public sealed record ScanSettings(
    ScanAuthMode Auth,
    ScanMode Mode,
    ProjectScope Target,
    IReadOnlyList<string> ExcludePaths,
    IReadOnlyList<string> KnowledgeBasePaths,
    string? ScanPromptFile,
    string? ValidationPromptFile,
    ValidationProviderSettings? ValidationProvider,
    DeepScanSettings? Deep,
    decimal? MaxTimeMinutes,
    bool OwnerSuggestions,
    string? OutputDir,
    decimal? MaxCostUsd,
    SeverityLevel? FailureSeverity,
    IReadOnlyList<string> LeadSources,
    int LeadWorkers,
    string OnLeadResolutionFailure,
    string? CyberAccessProgram);

public sealed record ProjectConfigProvenance(string? Path, IReadOnlyDictionary<string, string> Sources);

public sealed record ResolvedProjectConfig(ScanSettings Options, ProjectConfigProvenance ProjectConfig,
    JsonObject CodexOverrides, ProjectValidation? Validation);

public static class ProjectConfiguration
{
    private static readonly JsonSerializerOptions FileOptions = new(SecurityJson.Options)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static string? Discover(string directory)
    {
        for (var current = new DirectoryInfo(directory); current != null; current = current.Parent)
        {
            foreach (var name in new[] { "codex-security.json", ".codex-security.json" })
            {
                var file = Path.Combine(current.FullName, name);
                if (File.Exists(file))
                {
                    return file;
                }
            }

            if (Path.Exists(Path.Combine(current.FullName, ".git")))
            {
                break;
            }
        }

        return null;
    }

    public static async Task<ResolvedProjectConfig> LoadProjectConfigAsync(string? file = null,
        string? directory = null, ProjectConfig? overrides = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        directory = Path.GetFullPath(directory ?? Environment.CurrentDirectory);
        var path = file == null ? Discover(directory) : Path.GetFullPath(file, directory);
        try
        {
            if (path != null && !Path.GetExtension(path).Equals(".json", StringComparison.OrdinalIgnoreCase))
            {
                throw new ConfigurationException("Expected a JSON project file.");
            }

            if (path != null)
            {
                RepositoryPaths.ValidatePath(path);
            }

            var text = path == null ? "{}" : new UTF8Encoding(false, true).GetString(await File.ReadAllBytesAsync(path, cancellationToken));
            var document = SecurityJson.Deserialize<JsonElement>(text.TrimStart('\uFEFF'));
            CheckValues(document, true);
            var input = document.Deserialize<ProjectConfig>(FileOptions)
                ?? throw new ConfigurationException("Expected a project configuration object.");
            return ResolveProjectConfig(input, directory, overrides, path);
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException or IOException or UnauthorizedAccessException)
        {
            throw new ConfigurationException($"Cannot load project configuration {path}: {ex.Message}", ex);
        }
    }

    public static ResolvedProjectConfig ResolveProjectConfig(ProjectConfig input, string? directory = null,
        ProjectConfig? overrides = null, string? file = null)
    {
        directory = Path.GetFullPath(directory ?? Environment.CurrentDirectory);
        file = file == null ? null : Path.GetFullPath(file, directory);
        var basePath = file == null ? directory : Path.GetDirectoryName(file)!;
        var sources = new Dictionary<string, string>(StringComparer.Ordinal);
        overrides ??= new();
        Validate(input);
        Validate(overrides);

        // Retain the base directory of each path until after choosing its layer.
        T Pick<T>(string key, T project, T cli)
        {
            sources[key] = cli != null ? "cli" : project != null ? "project" : "default";
            return cli != null ? cli : project;
        }

        string? ResolveFile(string key, string? project, string? cli)
        {
            var selected = Pick(key, project, cli);
            return selected == null ? null : Path.GetFullPath(selected, cli != null ? directory : basePath);
        }

        string[] ResolveFiles(string key, IReadOnlyList<string>? project, IReadOnlyList<string>? cli) =>
            (Pick(key, project, cli) ?? []).Select(value =>
                key == "scan.inputs" && value == "dependencies" ? value : Path.GetFullPath(value, cli != null ? directory : basePath)).ToArray();

        var scan = input.Scan ?? new();
        var flags = overrides.Scan ?? new();
        var mode = Pick("scan.mode", scan.Mode, flags.Mode) ?? ScanMode.Standard;
        var scope = Pick("scan.scope", scan.Scope, flags.Scope) ?? new ProjectScope(["."]);
        if (scope.Paths != null)
        {
            scope = scope with { Paths = RepositoryPaths.Scope(scope.Paths) };
        }

        var validationFile = ResolveFile("scan.validation_file", scan.ValidationFile, flags.ValidationFile);
        var time = Pick("scan.max_time_minutes", scan.MaxTimeMinutes, flags.MaxTimeMinutes);
        DeepScanSettings? deep = null;
        if (mode == ScanMode.Deep)
        {
            if (scope.Paths == null || validationFile != null || time > 5760)
            {
                throw new ConfigurationException("Deep mode requires a repository or paths, no validation file and at most 5760 minutes.");
            }

            var configured = scan.Deep;
            var requested = flags.Deep;
            var hours = Pick("scan.deep.max_time_hours", flags.MaxTimeMinutes == null ? configured?.MaxTimeHours : null, requested?.MaxTimeHours);
            if (requested?.MaxTimeHours != null && flags.MaxTimeMinutes == null)
            {
                time = null;
            }

            if (time != null && hours != null && time != hours * 60)
            {
                throw new ConfigurationException("Conflicting time limits in minutes and hours.");
            }

            time ??= (hours ?? 96) * 60;
            deep = new(
                Pick("scan.deep.workers", configured?.Workers, requested?.Workers) ?? 4,
                Pick("scan.deep.subagents_per_worker", configured?.SubagentsPerWorker, requested?.SubagentsPerWorker) ?? 3,
                Pick("scan.deep.stop_after_no_new", configured?.StopAfterNoNew, requested?.StopAfterNoNew) ?? 4,
                Pick("scan.deep.stop_after_consecutive_errors", configured?.StopAfterConsecutiveErrors, requested?.StopAfterConsecutiveErrors) ?? 3,
                Pick("scan.deep.max_discovery_runs", configured?.MaxDiscoveryRuns, requested?.MaxDiscoveryRuns) ?? 40,
                time / 60);
        }
        else if (flags.Deep != null)
        {
            throw new ConfigurationException("Deep overrides require deep mode.");
        }

        var options = new ScanSettings(
            Pick("auth", input.Auth, overrides.Auth) ?? ScanAuthMode.Auto,
            mode,
            scope,
            (Pick("scan.exclude_paths", scan.ExcludePaths, flags.ExcludePaths) ?? [])
                .Select(p => RepositoryPaths.Normalize(p, false)).Distinct(StringComparer.Ordinal).ToArray(),
            ResolveFiles("scan.knowledge_base", scan.KnowledgeBase, flags.KnowledgeBase),
            ResolveFile("scan.instructions_file", scan.InstructionsFile, flags.InstructionsFile),
            validationFile,
            Pick("scan.validation.provider", scan.Validation, flags.Validation),
            deep,
            time,
            Pick("scan.owner_suggestions", scan.OwnerSuggestions, flags.OwnerSuggestions) ?? false,
            ResolveFile("output.directory", input.Output?.Directory, overrides.Output?.Directory),
            Pick("limits.max_cost_usd_per_scan", input.Limits?.MaxCostUsdPerScan, overrides.Limits?.MaxCostUsdPerScan),
            Pick("policy.fail_on_severity", input.Policy?.FailOnSeverity, overrides.Policy?.FailOnSeverity),
            ResolveFiles("scan.inputs", scan.Inputs, flags.Inputs),
            Pick("scan.lead_workers", scan.LeadWorkers, flags.LeadWorkers) ?? 1,
            Pick("scan.on_lead_resolution_failure", scan.OnLeadResolutionFailure, flags.OnLeadResolutionFailure) ?? "warn",
            Pick("scan.cyber_access_program", scan.CyberAccessProgram, flags.CyberAccessProgram));

        var native = new JsonObject();
        Merge(native, input.Codex, "codex", "project", sources);
        Merge(native, overrides.Codex, "codex", "cli", sources);
        return new(options, new(file, sources.AsReadOnly()), native,
            overrides.Validation ?? overrides.Exploitability ?? input.Validation ?? input.Exploitability);
    }

    private static void Merge(JsonObject target, JsonObject? values, string prefix, string layer, Dictionary<string, string> sources)
    {
        if (values == null)
        {
            return;
        }

        foreach (var (key, value) in values)
        {
            var path = prefix + "." + key;
            if (value is JsonObject child)
            {
                if (target[key] is not JsonObject)
                {
                    target[key] = new JsonObject();
                }

                sources.Remove(path);
                Merge(target[key]!.AsObject(), child, path, layer, sources);
            }
            else
            {
                foreach (var old in sources.Keys.Where(k => k.StartsWith(path + ".", StringComparison.Ordinal)).ToArray())
                {
                    sources.Remove(old);
                }

                target[key] = value?.DeepClone();
                sources[path] = layer;
            }
        }
    }

    private static void CheckValues(JsonElement value, bool root = false)
    {
        if (value.ValueKind == JsonValueKind.Null)
        {
            throw new ConfigurationException("Omit unused project settings instead of setting them to null.");
        }

        if (value.ValueKind == JsonValueKind.Object)
        {
            foreach (var field in value.EnumerateObject())
            {
                if (!root || field.Name != "codex")
                {
                    CheckValues(field.Value);
                }
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in value.EnumerateArray())
            {
                CheckValues(item);
            }
        }
    }

    private static void Validate(ProjectConfig input)
    {
        var scan = input.Scan;
        if ((input.Validation != null && input.Exploitability != null) || input.Limits?.MaxCostUsdPerScan <= 0
            || input.Policy?.FailOnSeverity == SeverityLevel.Informational || scan?.MaxTimeMinutes <= 0
            || scan?.LeadWorkers <= 0 || scan?.OnLeadResolutionFailure is not (null or "warn" or "fail")
            || scan?.CyberAccessProgram is not (null or "standard" or "daybreak_blue" or "daybreak_red")
            || scan?.Deep is { Workers: <= 0 } or { SubagentsPerWorker: < 0 } or { StopAfterNoNew: <= 0 }
                or { StopAfterConsecutiveErrors: <= 0 } or { MaxDiscoveryRuns: <= 0 } or { MaxTimeHours: <= 0 or > 96 })
        {
            throw new ConfigurationException("Invalid or conflicting project settings, policy or limits.");
        }

        if (new[] { input.Output?.Directory, scan?.InstructionsFile, scan?.ValidationFile, input.Schema, scan?.Validation?.Provider }
            .Any(s => s != null && string.IsNullOrWhiteSpace(s))
            || (scan?.Inputs ?? []).Concat(scan?.KnowledgeBase ?? []).Any(string.IsNullOrWhiteSpace))
        {
            throw new ConfigurationException("Configuration paths and identifiers must be nonempty.");
        }

        var validation = input.Validation ?? input.Exploitability;
        var continuum = scan?.Validation?.Continuum;
        var tenzai = scan?.Validation?.Tenzai;
        if (validation?.Analyzers is { Repository: null, Stacks: null }
            || (validation?.EvidenceSources ?? []).Any(e => string.IsNullOrWhiteSpace(e?.Server) || string.IsNullOrWhiteSpace(e.Instructions))
            || validation?.Scope?.ExcludePaths?.Any(string.IsNullOrWhiteSpace) == true
            || (continuum != null && string.IsNullOrWhiteSpace(continuum.EnvironmentId))
            || (tenzai != null && (string.IsNullOrWhiteSpace(tenzai.TargetUrl) || string.IsNullOrWhiteSpace(tenzai.ApplicationId)))
            || continuum?.WaitMinutes is <= 0 or > 240 || tenzai?.WaitMinutes is <= 0 or > 240
            || new[]
            {
                validation?.Scope?.Instructions,
                validation?.Analyzers?.Stacks?.Input,
                continuum?.AwsProfile,
                continuum?.AwsRegion,
                continuum?.ConsoleBaseUrl,
                tenzai?.ConsoleBaseUrl,
            }.Any(s => s != null && string.IsNullOrWhiteSpace(s)))
        {
            throw new ConfigurationException("Invalid validation settings.");
        }

        if (scan?.Scope is { } scope)
        {
            if (new object?[] { scope.Paths, scope.Diff, scope.WorkingTree }.Count(x => x != null) != 1
                || (scope.Diff != null && (string.IsNullOrWhiteSpace(scope.Diff.Base) || string.IsNullOrWhiteSpace(scope.Diff.Head)))
                || (scope.WorkingTree != null && string.IsNullOrWhiteSpace(scope.WorkingTree.Base)))
            {
                throw new ConfigurationException("Choose exactly one valid paths, diff or working_tree scope.");
            }

            if (scope.Paths != null)
            {
                RepositoryPaths.Scope(scope.Paths);
            }
        }
    }
}
