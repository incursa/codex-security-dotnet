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
using Incursa.OpenAI.CodexSecurity.Cli;

namespace Incursa.OpenAI.CodexSecurity.Tests;

public sealed class ProtocolTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ForwardsProgressAndCancellationAndWaitsForReceipt(bool remediation)
    {
        using var files = new Workspace();
        const string revision = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var identity = new ExecutionIdentity("run", "attempt", "build");
        object parameters = remediation
            ? new HostedRemediationInput(1, files.Root, revision, "configured", "medium", identity, RemediationOperation.Verify, new("id", "context"))
            : new HostedScanInput(2, Directory.CreateDirectory(Path.Combine(files.Root, "repo")).FullName, revision, "configured", "medium",
                identity, Path.Combine(files.Root, "out"), Path.Combine(files.Root, "state"));
        var options = new CodexSecurityClientOptions { ReadRevisionAsync = (_, _) => Task.FromResult(revision) };
        var output = new StringWriter();
        using var input = new HostInput(output, parameters);
        var code = remediation
            ? await HostedProtocol.RunRemediationAsync(input, output, options)
            : await HostedProtocol.RunScanAsync(input, output, options);
        Assert.Equal(1, code);
        var messages = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(SecurityJson.Deserialize<JsonElement>).ToArray();
        Assert.Equal(4, messages.Length);
        Assert.Equal("execution.run", messages[0].GetProperty("method").GetString());
        Assert.Equal(remediation ? "remediation.progress" : "scan.progress", messages[1].GetProperty("method").GetString());
        Assert.Equal("execution.cancel", messages[2].GetProperty("method").GetString());
        Assert.Equal("canceled", messages[3].GetProperty("result").GetProperty("status").GetString());
        Assert.Equal(42, messages[3].GetProperty("id").GetInt32());
    }

    [Theory]
    [InlineData("scan", """{"jsonrpc":"1.0","id":"a","method":"run"}""")]
    [InlineData("remediate", """{"jsonrpc":"2.0","id":"a","method":"run","params":{}}""")]
    [InlineData("scan", "invalid")]
    public async Task ReportsInvalidHostRequests(string command, string json)
    {
        var output = new StringWriter();
        using var input = new StringReader(json);
        var code = await new CommandLine(new(), input).RunAsync([command, "--host"], output, TextWriter.Null);
        Assert.Equal(2, code);
        Assert.Contains("\"error\"", output.ToString());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task HandlesDisconnectDuringDispatch(bool closedOutput)
    {
        using var files = new Workspace();
        const string revision = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var parameters = new HostedRemediationInput(1, files.Root, revision, "configured", "medium",
            new("run", "attempt", "build"), RemediationOperation.Verify, new("id", "context"));
        var options = new CodexSecurityClientOptions { ReadRevisionAsync = (_, _) => Task.FromResult(revision) };
        var request = new { jsonrpc = "2.0", method = "run", id = 42, @params = parameters };
        using var input = new StringReader(JsonSerializer.Serialize(request, new JsonSerializerOptions(SecurityJson.Options) { WriteIndented = false }));
        using var output = new StringWriter();
        if (closedOutput)
        {
            output.Close();
        }

        Assert.Equal(2, await HostedProtocol.RunRemediationAsync(input, output, options));
        if (!closedOutput)
        {
            var responses = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(2, responses.Length);
            var terminal = SecurityJson.Deserialize<JsonElement>(responses[1]);
            Assert.Equal(42, terminal.GetProperty("id").GetInt32());
            Assert.Equal(-32000, terminal.GetProperty("error").GetProperty("code").GetInt32());
        }
    }

    [Fact]
    public async Task HandlesFailureWritingProtocolError()
    {
        using var input = new StringReader("invalid");
        using var output = new BrokenWriter();
        Assert.Equal(2, await HostedProtocol.RunScanAsync(input, output));
        Assert.Equal(1, output.Attempts);
    }

    [Fact]
    public void RoundTripsUsageJournals()
    {
        var now = DateTimeOffset.UnixEpoch;
        var entry = new OperationTelemetryEvent(1, "attempt_finished", "event", "operation", "attempt", "scope",
            now, now, "scan", "sdk", CodexSecurityClient.Version, new(1, 0), Outcome: "completed",
            Measurement: new("complete", now, 1, 0, new(200, 30, 10)));
        var text = SecurityJson.Serialize(entry);
        Assert.Contains("\"input_tokens\": 200", text);
        Assert.Equal(entry, SecurityJson.Deserialize<OperationTelemetryEvent>(text));
    }

    private sealed class BrokenWriter : StringWriter
    {
        public int Attempts { get; private set; }

        public override Task WriteLineAsync(string? value)
        {
            Attempts++;
            return Task.FromException(new IOException("Disconnected."));
        }
    }

    private sealed class HostInput(StringWriter output, object parameters) : TextReader
    {
        private int step;

        public override ValueTask<string?> ReadLineAsync(CancellationToken cancellationToken)
        {
            var requestId = step == 0 ? null : SecurityJson.Deserialize<JsonElement>(output.ToString().Split('\n')[0]).GetProperty("id").GetString();
            object? message = step++ switch
            {
                0 => new { jsonrpc = "2.0", method = "run", id = 42, @params = parameters },
                1 => new
                {
                    jsonrpc = "2.0",
                    method = "execution.progress",
                    @params = new { requestId, @event = new ExecutionEvent("progress", new("discovery", 1, 2)) },
                },
                2 => new { jsonrpc = "2.0", method = "cancel", @params = new { id = 42 } },
                3 => new { jsonrpc = "2.0", id = requestId, result = new ExecutionReceipt(requestId!, ExecutionStatus.Canceled) },
                _ => null,
            };
            return ValueTask.FromResult(message == null ? null : SecurityJson.Serialize(message));
        }
    }
}
