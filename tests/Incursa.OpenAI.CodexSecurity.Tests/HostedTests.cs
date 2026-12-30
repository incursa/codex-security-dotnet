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

namespace Incursa.OpenAI.CodexSecurity.Tests;

public sealed class HostedTests
{
    private static readonly string Revision = new('a', 40);
    private static readonly ExecutionIdentity Identity = new("run", "attempt", "build");

    [Fact]
    public async Task ReportsScopeLinksBeforeLookingUpTheirTargets()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var files = new Workspace();
        var input = Scan(files);
        var host = new Host();
        var client = new CodexSecurityClient(Options(host));
        files.Write("repo/real/file");
        Directory.CreateSymbolicLink(Path.Combine(input.Repository, "alias"), "real");
        File.CreateSymbolicLink(Path.Combine(input.Repository, "real/broken"), "missing-target");
        foreach (var path in new[] { "alias/file", "alias/absent", "real/broken" })
        {
            var error = await Assert.ThrowsAsync<PreparationException>(() => client.RunHostedScanAsync(input with { Scope = new([path]) }));
            Assert.Equal("scope_alias", error.Reason);
            Assert.DoesNotContain("missing-target", error.Message);
        }

        var missing = await Assert.ThrowsAsync<PreparationException>(() => client.RunHostedScanAsync(input with { Scope = new(["absent"]) }));
        Assert.Equal("scope_missing", missing.Reason);
        Assert.Equal(0, host.Calls);
    }

    [Fact]
    public async Task DispatchesOnceWithNormalizedScopeAndCorrelatesProgress()
    {
        using var files = new Workspace();
        files.Write("repo/a/file");
        files.Write("repo/b/file");
        var scan = Scan(files) with { Scope = new(["b", "./a", "b"], ["a/cache"]), SeverityRubric = SeverityRubricSnapshot.Create("policy") };
        var host = new Host();
        var client = new CodexSecurityClient(Options(host));
        var result = await client.RunHostedScanAsync(scan, host);
        Assert.Equal(ExecutionStatus.Completed, result.Status);
        Assert.Equal(1, host.Calls);
        Assert.Equal(["a", "b"], host.ScanRequest!.Scope.Paths);
        Assert.Equal(result.ScanId, host.ScanRequest.ScanId);
        Assert.Equal(["findings.json", "report.md", "scan-manifest.json"], result.Artifacts.Select(a => a.Path));
        Assert.All(result.Artifacts, artifact => Assert.Equal(64, artifact.Sha256.Length));
        Assert.Equal(result.Execution!.RequestId, host.ScanRequest.RequestId);
        Assert.Equal("discovery", host.Event?.Progress?.Phase);
        var request = new HostRequest<ScanExecutionRequest>(host.ScanRequest.RequestId, "execution.run", host.ScanRequest);
        Assert.Equal("2.0", SecurityJson.Deserialize<JsonElement>(SecurityJson.Serialize(request)).GetProperty("jsonrpc").GetString());
    }

    [Fact]
    public async Task InvalidInputsNeverReachExecutor()
    {
        using var files = new Workspace();
        var input = Scan(files);
        var host = new Host();
        var client = new CodexSecurityClient(Options(host));
        await Assert.ThrowsAsync<ContractValidationException>(() => client.RunHostedScanAsync(input with { Version = 1 }));
        await Assert.ThrowsAsync<ContractValidationException>(() => client.RunHostedScanAsync(input with { Revision = "main" }));
        await Assert.ThrowsAsync<ContractValidationException>(() => client.RunHostedScanAsync(input with { SeverityRubric = new("text", 1, "bad") }));
        await Assert.ThrowsAsync<InvalidTargetException>(() => client.RunHostedScanAsync(input with { Scope = new(["../out"]) }));
        await Assert.ThrowsAsync<InvalidTargetException>(() => client.RunHostedScanAsync(input with { Scope = new([".", "a"]) }));
        await Assert.ThrowsAsync<PreparationException>(() => client.RunHostedScanAsync(input with { Revision = new string('b', 40) }));
        await Assert.ThrowsAsync<PreparationException>(() => client.RunHostedScanAsync(input with { Scope = new(["a"]), BaseRevision = Revision }));
        await Assert.ThrowsAsync<OperationCanceledException>(() => client.RunHostedScanAsync(input, cancellationToken: new(true)));
        await Assert.ThrowsAsync<ContractValidationException>(() => client.RunHostedRemediationAsync(Remediation(files) with { Finding = new("id", " ") }));
        Assert.Equal(0, host.Calls);
    }

    [Theory]
    [InlineData(ExecutionStatus.Failed)]
    [InlineData(ExecutionStatus.Canceled)]
    [InlineData(ExecutionStatus.AcceptanceUnknown)]
    public async Task RetainsNoncompletedReceipts(ExecutionStatus status)
    {
        using var files = new Workspace();
        var host = new Host { Status = status };
        var result = await new CodexSecurityClient(Options(host)).RunHostedScanAsync(Scan(files));
        Assert.Equal(status, result.Status);
        Assert.Equal(status, result.Execution?.Status);
        Assert.Equal(1, host.Calls);
    }

    [Fact]
    public async Task RejectsForeignReceiptsMissingSessionsAndDrift()
    {
        using var files = new Workspace();
        var input = Scan(files);
        var mismatched = new CodexSecurityClient(Options(new() { Foreign = true }));
        Assert.Equal("INVALID_RESULT", (await mismatched.RunHostedScanAsync(input)).Error?.Code);
        var incomplete = new CodexSecurityClient(Options(new() { SessionId = null }));
        Assert.Equal("INVALID_RESULT", (await incomplete.RunHostedScanAsync(input)).Error?.Code);
        var checks = 0;
        var changing = new CodexSecurityClient(Options(new()) with
        {
            ReadRevisionAsync = (_, _) => Task.FromResult(++checks == 1 ? Revision : "changed"),
        });
        var result = await changing.RunHostedRemediationAsync(Remediation(files));
        Assert.Equal("revision_changed", result.Error?.Reason);
        Assert.Equal(ExecutionStatus.Completed, result.Execution?.Status);
        Assert.Null(result.Patch);
    }

    [Theory]
    [InlineData(RemediationOperation.Patch, "workspace-write")]
    [InlineData(RemediationOperation.Verify, "read-only")]
    public async Task RequiresOperationSpecificEvidence(RemediationOperation operation, string sandbox)
    {
        using var files = new Workspace();
        var host = new Host
        {
            Response = operation == RemediationOperation.Patch
                ? """{"patches":[{"occurrenceId":"F","files":["src/a"],"status":"verified","verification":"ran tests"}]}"""
                : """{"results":[{"id":"F","status":"fixed","evidence":"checked"}]}""",
        };
        var result = await new CodexSecurityClient(Options(host)).RunHostedRemediationAsync(Remediation(files) with { Operation = operation });
        Assert.Equal(ExecutionStatus.Completed, result.Status);
        Assert.Equal(sandbox, host.RemediationRequest?.Sandbox);
        Assert.Equal(operation == RemediationOperation.Patch, result.Patch != null);
        Assert.Equal(operation == RemediationOperation.Verify, result.Verification != null);
        Assert.Equal(1, host.Calls);
    }

    [Theory]
    [InlineData(RemediationOperation.Patch, "{}")]
    [InlineData(RemediationOperation.Patch, """{"patches":[{"occurrenceId":"F","files":[],"status":"verified","verification":"ok"}]}""")]
    [InlineData(RemediationOperation.Patch, """{"patches":[{"occurrenceId":"F","files":["../bad"],"status":"verified","verification":"ok"}]}""")]
    [InlineData(RemediationOperation.Patch, """{"patches":[{"occurrenceId":"F","files":[],"status":"blocked"}]}""")]
    [InlineData(RemediationOperation.Verify, """{"results":[{"id":"F","status":"fixed","evidence":" " }]}""")]
    [InlineData(RemediationOperation.Verify, """{"results":[{"id":"other","status":"fixed","evidence":"text"}]}""")]
    [InlineData(RemediationOperation.Verify, """{"results":[{"id":"F","status":"fixed","evidence":"text","checks":[{"status":"failed"}]}]}""")]
    public async Task RejectsBadRemediationReports(RemediationOperation operation, string response)
    {
        using var files = new Workspace();
        var client = new CodexSecurityClient(Options(new() { Response = response }));
        var result = await client.RunHostedRemediationAsync(Remediation(files) with { Operation = operation });
        Assert.Equal("INVALID_RESULT", result.Error?.Code);
        Assert.Equal(ExecutionStatus.Failed, result.Status);
        Assert.Equal(response, result.Execution?.FinalResponse);
    }

    [Fact]
    public async Task DetectsArtifactTamperingAfterCompletedExecution()
    {
        using var files = new Workspace();
        var client = new CodexSecurityClient(Options(new() { Tamper = true }));
        var result = await client.RunHostedScanAsync(Scan(files));
        Assert.Equal(ExecutionStatus.Completed, result.Execution?.Status);
        Assert.Equal(ExecutionStatus.Failed, result.Status);
        Assert.Contains("digest", result.Error!.Message);
        Assert.Empty(result.Artifacts);
    }

    private static HostedScanInput Scan(Workspace files) => new(2, Directory.CreateDirectory(Path.Combine(files.Root, "repo")).FullName,
        Revision, "configured", "medium", Identity, Path.Combine(files.Root, "out"), Path.Combine(files.Root, "state"));

    private static HostedRemediationInput Remediation(Workspace files) =>
        new(1, files.Root, Revision, "configured", "high", Identity, RemediationOperation.Patch, new("F", "context"));

    private static CodexSecurityClientOptions Options(Host host) => new()
    {
        ReadRevisionAsync = (_, _) => Task.FromResult(Revision),
        ScanExecutor = host,
        RemediationExecutor = host,
    };

    private sealed class Host : IScanExecutor, IRemediationExecutor, IProgress<ExecutionEvent>
    {
        public string? Response { get; init; }
        public string? SessionId { get; init; } = "session";
        public bool Foreign { get; init; }
        public bool Tamper { get; init; }
        public ExecutionStatus Status { get; init; } = ExecutionStatus.Completed;
        public int Calls { get; private set; }
        public ScanExecutionRequest? ScanRequest { get; private set; }
        public RemediationExecutionRequest? RemediationRequest { get; private set; }
        public ExecutionEvent? Event { get; private set; }

        public void Report(ExecutionEvent value) => Event = value;

        public Task<ExecutionReceipt> RunAsync(ScanExecutionRequest request, IProgress<ExecutionEvent>? progress, CancellationToken cancellationToken)
        {
            Calls++;
            ScanRequest = request;
            var output = Directory.CreateDirectory(request.Runtime.OutputDirectory!).FullName;
            var json = SecurityJson.Serialize(new FindingsDocument(request.ScanId, []));
            File.WriteAllText(Path.Combine(output, "findings.json"), json);
            File.WriteAllText(Path.Combine(output, "report.md"), Tamper ? "altered" : "report");
            var manifest = new ScanManifest(new(request.ScanId, "completed",
                new("git_revision", "id", "repo", request.Revision), new(request.Scope.Paths, request.Scope.ExcludePaths ?? []),
                new("producer", "1"), DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch,
                [new("findings.json", RecordHash.Sha256(json), "application/json"), new("report.md", RecordHash.Sha256("report"), "text/markdown")]));
            File.WriteAllText(Path.Combine(output, "scan-manifest.json"), SecurityJson.Serialize(manifest));
            progress?.Report(new("progress", new("discovery", 1, 2)));
            return Task.FromResult(new ExecutionReceipt(Foreign ? "foreign" : request.RequestId, Status, SessionId));
        }

        public Task<ExecutionReceipt> RunAsync(RemediationExecutionRequest request, IProgress<ExecutionEvent>? progress, CancellationToken cancellationToken)
        {
            Calls++;
            RemediationRequest = request;
            return Task.FromResult(new ExecutionReceipt(request.RequestId, Status, SessionId, Response));
        }
    }
}
