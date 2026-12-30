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
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.CodexSecurity;

public enum ExecutionStatus
{
    Completed,
    Failed,
    Canceled,
    AcceptanceUnknown,
}

public enum RemediationOperation
{
    Patch,
    Verify,
}

public enum VerificationMode
{
    Standard,
    Static,
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record ExecutionIdentity(string RunId, string AttemptId, string BuildId);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record HostedScope(IReadOnlyList<string> Paths, IReadOnlyList<string>? ExcludePaths = null);

public sealed record HostedRuntime(string PluginRoot, string PluginVersion, string? OutputDirectory = null,
    string? StateDirectory = null, IReadOnlyDictionary<string, string>? Environment = null);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record HostedScanInput(int Version, string Repository, string Revision, string Model, string ReasoningEffort,
    ExecutionIdentity Identity, string OutputDirectory, string StateDirectory, HostedScope? Scope = null,
    string? BaseRevision = null, SeverityRubricSnapshot? SeverityRubric = null, bool? OwnerSuggestions = null);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record RemediationFinding(string Id, string Context);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record HostedRemediationInput(int Version, string Repository, string Revision, string Model, string ReasoningEffort,
    ExecutionIdentity Identity, RemediationOperation Operation, RemediationFinding Finding, string? Instructions = null,
    string? ValidationInstructions = null, VerificationMode? VerificationMode = null);

public sealed record ScanExecutionRequest(int Version, string Repository, string Revision, string Model, string ReasoningEffort,
    ExecutionIdentity Identity, string RequestId, string ScanId, HostedScope Scope, HostedRuntime Runtime, string Prompt,
    string? BaseRevision = null, SeverityRubricSnapshot? SeverityRubric = null);

public sealed record RemediationExecutionRequest(int Version, string Repository, string Revision, string Model, string ReasoningEffort,
    ExecutionIdentity Identity, string RequestId, string FindingId, RemediationOperation Operation, string Sandbox,
    HostedRuntime Runtime, string Prompt);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record ExecutionError(int Code, string Message, JsonElement? Data = null);

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record ExecutionReceipt(string RequestId, ExecutionStatus Status, string? SessionId = null,
    string? FinalResponse = null, JsonElement? Usage = null, string? Message = null, ExecutionError? Error = null);

public sealed record HostedError(string Code, string Message, string? Reason = null);

public sealed record HostedProvenance(string CliVersion, string PluginVersion, string BuildId);

public sealed record HostedScanResult(int Version, string Repository, string Revision, ExecutionIdentity Identity,
    HostedScope Scope, string OutputDirectory, string ScanId, HostedProvenance Provenance, ExecutionStatus Status,
    ExecutionReceipt? Execution, HostedError? Error, string? BaseRevision, SeverityRubricSnapshot? SeverityRubric,
    IReadOnlyList<HostedArtifact> Artifacts)
{
    public string PluginVersion => Provenance.PluginVersion;
}

public sealed record HostedRemediationResult(int Version, string Repository, string Revision, ExecutionIdentity Identity,
    string FindingId, RemediationOperation Operation, HostedProvenance Provenance, ExecutionStatus Status,
    ExecutionReceipt? Execution, HostedError? Error, FindingPatch? Patch, FindingVerification? Verification);

public sealed record HostRequest<T>(string Id, string Method, T Params, string Jsonrpc = "2.0");

public sealed record HostResponse<T>(string Id, T Result, string Jsonrpc = "2.0");

public interface IScanExecutor
{
    Task<ExecutionReceipt> RunAsync(ScanExecutionRequest request, IProgress<ExecutionEvent>? progress, CancellationToken cancellationToken);
}

public interface IRemediationExecutor
{
    Task<ExecutionReceipt> RunAsync(RemediationExecutionRequest request, IProgress<ExecutionEvent>? progress, CancellationToken cancellationToken);
}

public sealed partial class CodexSecurityClient
{
    public async Task<HostedScanResult> RunHostedScanAsync(HostedScanInput input, IProgress<ExecutionEvent>? progress = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var root = ValidateExecution(input.Version, 2, input.Repository, input.Revision, input.Model, input.ReasoningEffort, input.Identity);
        input.SeverityRubric?.Validate();
        ArgumentException.ThrowIfNullOrWhiteSpace(input.OutputDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(input.StateDirectory);
        var output = Path.GetFullPath(input.OutputDirectory);
        var state = Path.GetFullPath(input.StateDirectory);
        RepositoryPaths.CheckOutput(root, output);
        RepositoryPaths.CheckOutput(root, state);
        var paths = RepositoryPaths.Scope(input.Scope == null ? ["."] : input.Scope.Paths);
        var exclusions = (input.Scope?.ExcludePaths ?? []).Select(p => RepositoryPaths.Normalize(p, false)).Distinct().Order(StringComparer.Ordinal).ToArray();
        if (input.BaseRevision != null && (!ValidRevision(input.BaseRevision) || paths[0] != "." || exclusions.Length > 0))
        {
            throw new PreparationException("scope_syntax", "Expected a pinned base revision without path filters.");
        }

        foreach (var path in paths)
        {
            RepositoryPaths.Existing(root, path, hostedScope: true);
        }

        var executor = options.ScanExecutor ?? throw new ConfigurationException("An IScanExecutor is required.");
        await CheckRevisionAsync(root, input.Revision, cancellationToken);
        var scope = new HostedScope(paths, exclusions);
        var runtime = new HostedRuntime(options.PluginRoot, options.PluginVersion, output, state,
            new Dictionary<string, string> { ["CODEX_SECURITY_STATE_DIR"] = state });
        var request = new ScanExecutionRequest(2, root, input.Revision, input.Model, input.ReasoningEffort, input.Identity,
            Guid.NewGuid().ToString(), Guid.NewGuid().ToString(), scope, runtime,
            SecurityJson.Serialize(new { scope, input.BaseRevision, input.SeverityRubric, input.OwnerSuggestions }),
            input.BaseRevision, input.SeverityRubric);
        var outcome = await ExecuteAsync(request.RequestId, root, input.Revision,
            () => executor.RunAsync(request, progress, cancellationToken), cancellationToken);
        IReadOnlyList<HostedArtifact> artifacts = [];
        if (outcome.Status == ExecutionStatus.Completed)
        {
            try
            {
                artifacts = await HostedArtifacts.VerifyAsync(request);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CodexSecurityException or JsonException or ArgumentException)
            {
                outcome = new(ExecutionStatus.Failed, outcome.Receipt, new("INVALID_RESULT", ex.Message));
            }
        }

        return new(2, root, input.Revision, input.Identity, scope, output, request.ScanId,
            new(Version, runtime.PluginVersion, input.Identity.BuildId), outcome.Status, outcome.Receipt, outcome.Error,
            input.BaseRevision, input.SeverityRubric, artifacts);
    }

    public async Task<HostedRemediationResult> RunHostedRemediationAsync(HostedRemediationInput input,
        IProgress<ExecutionEvent>? progress = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var root = ValidateExecution(input.Version, 1, input.Repository, input.Revision, input.Model, input.ReasoningEffort, input.Identity);
        if (string.IsNullOrWhiteSpace(input.Finding?.Id) || string.IsNullOrWhiteSpace(input.Finding.Context)
            || !Enum.IsDefined(input.Operation) || (input.VerificationMode != null && !Enum.IsDefined(input.VerificationMode.Value)))
        {
            throw new ContractValidationException("Invalid remediation input.");
        }

        var executor = options.RemediationExecutor ?? throw new ConfigurationException("An IRemediationExecutor is required.");
        await CheckRevisionAsync(root, input.Revision, cancellationToken);
        var patch = input.Operation == RemediationOperation.Patch;
        var runtime = new HostedRuntime(options.PluginRoot, options.PluginVersion);
        var request = new RemediationExecutionRequest(1, root, input.Revision, input.Model, input.ReasoningEffort, input.Identity,
            Guid.NewGuid().ToString(), input.Finding.Id, input.Operation, patch ? "workspace-write" : "read-only", runtime,
            SecurityJson.Serialize(new { input.Operation, input.Finding, input.Instructions, input.ValidationInstructions, input.VerificationMode }));
        var outcome = await ExecuteAsync(request.RequestId, root, input.Revision,
            () => executor.RunAsync(request, progress, cancellationToken), cancellationToken);
        var result = new HostedRemediationResult(1, root, input.Revision, input.Identity, input.Finding.Id, input.Operation,
            new(Version, runtime.PluginVersion, input.Identity.BuildId), outcome.Status, outcome.Receipt, outcome.Error, null, null);
        if (outcome.Status != ExecutionStatus.Completed)
        {
            return result;
        }

        try
        {
            var response = outcome.Receipt!.FinalResponse ?? throw new ContractValidationException("Missing final response.");
            if (patch)
            {
                var patches = SecurityJson.Deserialize<PatchResult>(response).Patches;
                if (patches.Count != 1 || patches[0]?.OccurrenceId != request.FindingId)
                {
                    throw new ContractValidationException("Expected one patch for this finding.");
                }

                ValidatePatch(patches[0]);
                return result with { Patch = patches[0] };
            }

            var verifications = SecurityJson.Deserialize<VerificationResult>(response).Results;
            if (verifications.Count != 1 || verifications[0]?.Id != request.FindingId || string.IsNullOrWhiteSpace(verifications[0].Evidence))
            {
                throw new ContractValidationException("Expected one evidence-backed verification for this finding.");
            }

            var verification = verifications[0];
            if (verification.Status == VerificationStatus.Fixed && verification.AdditionalProperties?.TryGetValue("checks", out var checks) == true
                && checks.ValueKind == JsonValueKind.Array && checks.EnumerateArray().Any(c => c.ValueKind == JsonValueKind.Object
                    && c.TryGetProperty("status", out var status) && status.ToString() is "failed" or "not_run"))
            {
                throw new ContractValidationException("Verification contradicts reported checks.");
            }

            return result with { Verification = verification };
        }
        catch (Exception ex) when (ex is JsonException or CodexSecurityException)
        {
            return result with { Status = ExecutionStatus.Failed, Error = new("INVALID_RESULT", ex.Message) };
        }
    }

    private static void ValidatePatch(FindingPatch patch)
    {
        foreach (var file in patch.Files)
        {
            if (file == null || file.EndsWith('/') || file.EndsWith("/.", StringComparison.Ordinal))
            {
                throw new ContractValidationException("Expected a file path.");
            }

            RepositoryPaths.Normalize(file, false);
        }

        if ((patch.Status == PatchStatus.Verified && patch.Files.Count == 0)
            || (patch.Status == PatchStatus.NoChange && patch.Files.Count != 0)
            || string.IsNullOrWhiteSpace(patch.Status is PatchStatus.Verified or PatchStatus.NoChange ? patch.Verification : patch.Reason))
        {
            throw new ContractValidationException("Patch status requires corresponding files and evidence.");
        }
    }

    private static bool ValidRevision(string revision) => Regex.IsMatch(revision, @"\A(?:[a-f0-9]{40}|[a-f0-9]{64})\z");

    private static string ValidateExecution(int version, int expected, string repository, string revision, string model,
        string reasoningEffort, ExecutionIdentity identity)
    {
        if (version != expected || identity == null || reasoningEffort == null
            || new[] { repository, revision, model, identity.RunId, identity.AttemptId, identity.BuildId }.Any(string.IsNullOrWhiteSpace)
            || !ValidRevision(revision))
        {
            throw new ContractValidationException("Invalid hosted protocol version, identity, revision or execution settings.");
        }

        return RepositoryPaths.Root(repository);
    }

    private async Task CheckRevisionAsync(string root, string revision, CancellationToken cancellationToken)
    {
        var actual = await options.ReadRevisionAsync(root, cancellationToken);
        if (actual != revision)
        {
            throw new PreparationException("revision_mismatch", "Checkout does not match the frozen revision.");
        }
    }

    private async Task<Outcome> ExecuteAsync(string requestId, string root, string revision,
        Func<Task<ExecutionReceipt>> execute, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ExecutionReceipt? receipt = null;
        try
        {
            receipt = await execute();
            if (receipt == null || receipt.RequestId != requestId || !Enum.IsDefined(receipt.Status)
                || (receipt.Status == ExecutionStatus.Completed && string.IsNullOrWhiteSpace(receipt.SessionId)))
            {
                return new(ExecutionStatus.Failed, receipt, new("INVALID_RESULT", "Invalid execution receipt or request identifier."));
            }

            if (receipt.Status == ExecutionStatus.Completed)
            {
                await CheckRevisionAsync(root, revision, CancellationToken.None);
            }

            return new(receipt.Status, receipt, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not HostedProtocol.HostDisconnectedException)
        {
            var error = receipt == null ? new HostedError("EXECUTION_FAILED", ex.Message) : new HostedError("INVALID_RESULT", ex.Message, "revision_changed");
            return new(ExecutionStatus.Failed, receipt, error);
        }
    }

    private sealed record Outcome(ExecutionStatus Status, ExecutionReceipt? Receipt, HostedError? Error);
}

public sealed record PatchResult(IReadOnlyList<FindingPatch> Patches) : OpenContract;

public sealed record VerificationResult(IReadOnlyList<FindingVerification> Results) : OpenContract;
