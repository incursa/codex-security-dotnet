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
using System.Text.Json.Serialization;

namespace Incursa.OpenAI.CodexSecurity;

public static class SecurityJson
{
    public static JsonSerializerOptions Options { get; } = Create();

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);

    public static T Deserialize<T>(string json) =>
        JsonSerializer.Deserialize<T>(json, Options) ?? throw new JsonException("Expected a non-null document.");

    private static JsonSerializerOptions Create()
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            AllowDuplicateProperties = false,
            RespectNullableAnnotations = true,
            RespectRequiredConstructorParameters = true,
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower, false) },
        };
        options.MakeReadOnly(true);
        return options;
    }
}

public class CodexSecurityException(string message, Exception? inner = null) : Exception(message, inner);

public class ConfigurationException(string message, Exception? inner = null) : CodexSecurityException(message, inner);

public class InvalidTargetException(string message) : ConfigurationException(message);

public class ContractValidationException(string message, Exception? inner = null) : CodexSecurityException(message, inner);

public class ExecutionException(string message, int? exitCode = null, Exception? inner = null) : CodexSecurityException(message, inner)
{
    public int? ExitCode { get; } = exitCode;
}

public class PreparationException(string reason, string message) : CodexSecurityException(message)
{
    public string Reason { get; } = reason;
}

public enum SeverityLevel
{
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

public enum ConfidenceLevel
{
    Low,
    Medium,
    High,
}

public enum ScanMode
{
    Standard,
    Deep,
}

public enum ScanAuthMode
{
    Auto,
    Chatgpt,
    [JsonStringEnumMemberName("api-key")]
    ApiKey,
}

public enum PatchStatus
{
    Verified,
    NoChange,
    Blocked,
    Failed,
}

public enum VerificationStatus
{
    Fixed,
    StillVulnerable,
    Inconclusive,
}

public enum ValidationDisposition
{
    Reportable,
    Suppressed,
    NotApplicable,
    Deferred,
}

public abstract record OpenContract
{
    [JsonExtensionData]
    public Dictionary<string, JsonElement>? AdditionalProperties { get; init; }
}

public sealed record FindingSeverity(SeverityLevel Level, decimal? Score = null, string? ScoringSystem = null,
    string? Vector = null, string? Rationale = null, string? ChangeConditions = null) : OpenContract;

public sealed record FindingConfidence(ConfidenceLevel Level, string Rationale) : OpenContract;

public sealed record FindingLocation(string Path, int StartLine = 1, int? EndLine = null, string? Role = null) : OpenContract;

public sealed record FindingTaxonomy(string Category, IReadOnlyList<string> Cwe) : OpenContract;

public sealed record FindingIdentity(string Anchor, string? Instance = null) : OpenContract;

public sealed record FindingFingerprints(string Primary, string Algorithm = "codex-security/v1") : OpenContract;

public sealed record FindingProvenance(string Source, string? SourceFindingId = null) : OpenContract;

public sealed record FindingCodeEvidence(string Id, string Label, string Path, int StartLine, string Code,
    string Explanation, int? EndLine = null, string? Language = null, string? Role = null) : OpenContract;

public sealed record FindingValidation(string? Status = null, string? Summary = null, string? Method = null,
    JsonElement? Evidence = null, string? Disposition = null, string? Result = null) : OpenContract;

public sealed record Finding(
    string FindingId,
    string OccurrenceId,
    string RuleId,
    string Title,
    string Summary,
    FindingSeverity Severity,
    IReadOnlyList<FindingLocation> Locations,
    string Remediation = "") : OpenContract
{
    public FindingIdentity? Identity { get; init; }
    public FindingFingerprints? Fingerprints { get; init; }
    public FindingConfidence? Confidence { get; init; }
    public FindingTaxonomy? Taxonomy { get; init; }
    public FindingProvenance? Provenance { get; init; }
    public FindingValidation? Validation { get; init; }
    public IReadOnlyList<FindingCodeEvidence>? CodeEvidence { get; init; }
    public JsonElement? RootCause { get; init; }
    public JsonElement? AttackPath { get; init; }
    public IReadOnlyList<string>? RemediationTests { get; init; }
    public IReadOnlyList<string>? PreventiveControls { get; init; }
    public Dictionary<string, JsonElement>? Extensions { get; init; }

    [JsonIgnore]
    public FindingLocation? PrimaryLocation => Locations.FirstOrDefault(l => l.Role == "root_control") ?? Locations.FirstOrDefault();

    public void Validate()
    {
        if (new[] { FindingId, OccurrenceId, RuleId, Title }.Any(string.IsNullOrWhiteSpace)
            || Severity.Score is < 0 or > 10 || !Enum.IsDefined(Severity.Level)
            || Taxonomy?.Cwe.Any(string.IsNullOrWhiteSpace) == true)
        {
            throw new ContractValidationException("Invalid finding identity, title or severity.");
        }

        foreach (var location in Locations)
        {
            if (location is null || location.StartLine < 1 || location.EndLine < location.StartLine)
            {
                throw new ContractValidationException("Invalid finding location.");
            }

            RepositoryPaths.Normalize(location.Path, allowRoot: false);
        }
    }
}

public sealed record FindingsDocument(string ScanId, IReadOnlyList<Finding> Findings,
    string DocumentType = "codex-security.findings", string SchemaVersion = "1.0") : OpenContract
{
    public void Validate()
    {
        if (DocumentType != "codex-security.findings" || SchemaVersion != "1.0" || string.IsNullOrWhiteSpace(ScanId))
        {
            throw new ContractValidationException("Invalid findings document type, version or scan identifier.");
        }

        foreach (var finding in Findings)
        {
            if (finding == null)
            {
                throw new ContractValidationException("A finding must be an object.");
            }

            finding.Validate();
        }
    }
}

public sealed record ScanArtifact(string Path, string Sha256, string MediaType) : OpenContract;

public sealed record ScanScope(IReadOnlyList<string> IncludePaths, IReadOnlyList<string> ExcludePaths, string? Summary = null) : OpenContract;

public sealed record ScanTargetRecord(string Kind, string TargetId, string DisplayName, string? Revision = null,
    string? BaseRevision = null, string? HeadRevision = null, string? SnapshotDigest = null) : OpenContract;

public sealed record ScanProducer(string Name, string Version) : OpenContract;

public sealed record ThreatModel(string? Format = null, string? Content = null, string? Summary = null) : OpenContract;

public sealed record ScanRecord(string Id, string Status, ScanTargetRecord Target, ScanScope Scope,
    ScanProducer Producer, DateTimeOffset StartedAt, DateTimeOffset CompletedAt,
    IReadOnlyList<ScanArtifact> Artifacts, string FindingsRef = "findings.json", string? Mode = null,
    ThreatModel? ThreatModel = null) : OpenContract;

public sealed record ScanManifest(ScanRecord Scan, string DocumentType = "codex-security.scan-manifest",
    string SchemaVersion = "1.0") : OpenContract;

public sealed record ScanResult(FindingsDocument Findings, ScanManifest? Manifest = null, string? ScanDir = null,
    string? ThreadId = null, ScanCost? Cost = null, string? SarifPath = null, ThreatModel? ThreatModel = null) : OpenContract;

public sealed record FindingPatch(string OccurrenceId, PatchStatus Status, IReadOnlyList<string> Files,
    string? Verification = null, string? Reason = null) : OpenContract;

public sealed record FindingVerification(string Id, VerificationStatus Status, string Evidence) : OpenContract;

public sealed record ValidationProvenance(string Provider, string ProviderVersion, string? ReferenceId = null,
    string? ReferenceUrl = null, DateTimeOffset? ValidatedAt = null) : OpenContract;

public sealed record ValidationReport(string Id, ValidationDisposition Disposition, string Report,
    ValidationProvenance? Provenance = null) : OpenContract;

public sealed record ValidationContext(string Repository, Finding Finding, string? Instructions = null);

public interface IValidationProvider
{
    Task<ValidationReport> ValidateAsync(ValidationContext context, CancellationToken cancellationToken = default);
}

public sealed record ScanProgress(string Phase, int? FilesCompleted = null, int? FilesTotal = null) : OpenContract;

public sealed record ScanActivity(string Id, string Kind, string Status, string Description,
    IReadOnlyList<string> Paths, int? Worker = null) : OpenContract;

public sealed record ExecutionEvent(string Type, ScanProgress? Progress = null, ScanActivity? Activity = null) : OpenContract;

public sealed record ScanUsageMeasurement(string Coverage, DateTimeOffset ObservedAt, int ThreadCount,
    int MissingThreadCount, ScanTokenUsage? Usage = null, ScanCost? Cost = null,
    IReadOnlyList<string>? Warnings = null) : OpenContract;

public sealed record TelemetryCollection(int Persisted, int WriteFailures) : OpenContract;

public sealed record OperationTelemetryEvent(
    int SchemaVersion,
    string Type,
    string EventId,
    string OperationId,
    string AttemptId,
    string UsageScopeId,
    DateTimeOffset OccurredAt,
    DateTimeOffset ObservedAt,
    string Command,
    string Surface,
    string PackageVersion,
    TelemetryCollection Collection,
    string? Outcome = null,
    decimal? DurationMs = null,
    string? FailureCategory = null,
    ScanUsageMeasurement? Measurement = null,
    bool Resumed = false) : OpenContract;
