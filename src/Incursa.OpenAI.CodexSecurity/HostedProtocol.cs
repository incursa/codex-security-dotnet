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

namespace Incursa.OpenAI.CodexSecurity;

/// <summary>Runs a single hosted operation over caller-owned newline-delimited JSON streams.</summary>
public static class HostedProtocol
{
    private static readonly JsonSerializerOptions Wire = new(SecurityJson.Options) { WriteIndented = false };

    public static Task<int> RunScanAsync(TextReader input, TextWriter output, CodexSecurityClientOptions? options = null,
        CancellationToken cancellationToken = default) => RunAsync(input, output, options ?? new(), false, cancellationToken);

    public static Task<int> RunRemediationAsync(TextReader input, TextWriter output, CodexSecurityClientOptions? options = null,
        CancellationToken cancellationToken = default) => RunAsync(input, output, options ?? new(), true, cancellationToken);

    private static async Task<int> RunAsync(TextReader input, TextWriter output, CodexSecurityClientOptions options,
        bool remediation, CancellationToken cancellationToken)
    {
        try
        {
            return await RunRequestAsync(input, output, options, remediation, cancellationToken);
        }
        catch (HostDisconnectedException ex) when (!ex.CanWrite)
        {
            return 2;
        }
    }

    private static async Task<int> RunRequestAsync(TextReader input, TextWriter output, CodexSecurityClientOptions options,
        bool remediation, CancellationToken cancellationToken)
    {
        JsonElement? id = null;
        try
        {
            var run = await ReadAsync(input, cancellationToken);
            var identifier = run.GetProperty("id");
            if ((identifier.ValueKind != JsonValueKind.String && !(identifier.ValueKind == JsonValueKind.Number && identifier.TryGetInt64(out _)))
                || run.GetProperty("method").GetString() != "run")
            {
                throw new ContractValidationException("Expected a run request with an identifier.");
            }

            id = identifier;
            var executor = new StreamExecutor(input, output, identifier, remediation);
            var client = new CodexSecurityClient(options with { ScanExecutor = executor, RemediationExecutor = executor });
            var parameters = run.GetProperty("params").GetRawText();
            if (remediation)
            {
                var result = await client.RunHostedRemediationAsync(SecurityJson.Deserialize<HostedRemediationInput>(parameters),
                    cancellationToken: cancellationToken);
                await SendAsync(output, new { jsonrpc = "2.0", id, result });
                return result.Status == ExecutionStatus.Completed ? 0 : 1;
            }
            else
            {
                var result = await client.RunHostedScanAsync(SecurityJson.Deserialize<HostedScanInput>(parameters),
                    cancellationToken: cancellationToken);
                await SendAsync(output, new { jsonrpc = "2.0", id, result });
                return result.Status == ExecutionStatus.Completed ? 0 : 1;
            }
        }
        catch (Exception ex) when (ex is JsonException or CodexSecurityException or InvalidOperationException
            or ArgumentException or KeyNotFoundException or HostDisconnectedException { CanWrite: true })
        {
            var error = new
            {
                code = ex is HostDisconnectedException ? -32000 : -32602,
                message = ex.Message,
                data = new { reason = (ex as PreparationException)?.Reason },
            };
            await SendAsync(output, new { jsonrpc = "2.0", id, error });
            return 2;
        }
    }

    private static async Task<JsonElement> ReadAsync(TextReader input, CancellationToken token)
    {
        string line;
        try
        {
            line = await input.ReadLineAsync(token) ?? throw new EndOfStreamException("Host disconnected.");
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            throw new HostDisconnectedException(ex, canWrite: true);
        }

        var message = SecurityJson.Deserialize<JsonElement>(line);
        if (message.GetProperty("jsonrpc").GetString() != "2.0")
        {
            throw new ContractValidationException("Expected JSON-RPC 2.0.");
        }

        return message;
    }

    private static async Task SendAsync<T>(TextWriter output, T value)
    {
        var line = JsonSerializer.Serialize(value, Wire);
        try
        {
            await output.WriteLineAsync(line);
            await output.FlushAsync();
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            throw new HostDisconnectedException(ex, canWrite: false);
        }
    }

    internal sealed class HostDisconnectedException(Exception inner, bool canWrite) : Exception(inner.Message, inner)
    {
        public bool CanWrite { get; } = canWrite;
    }

    private sealed class StreamExecutor(TextReader input, TextWriter output, JsonElement runId, bool remediation)
        : IScanExecutor, IRemediationExecutor
    {
        public Task<ExecutionReceipt> RunAsync(ScanExecutionRequest request, IProgress<ExecutionEvent>? progress, CancellationToken cancellationToken) =>
            ExchangeAsync(request.RequestId, request, cancellationToken);

        public Task<ExecutionReceipt> RunAsync(RemediationExecutionRequest request, IProgress<ExecutionEvent>? progress, CancellationToken cancellationToken) =>
            ExchangeAsync(request.RequestId, request, cancellationToken);

        private async Task<ExecutionReceipt> ExchangeAsync<T>(string requestId, T request, CancellationToken token)
        {
            await SendAsync(output, new HostRequest<T>(requestId, "execution.run", request));
            var canceled = false;
            while (true)
            {
                var message = await ReadAsync(input, token);
                if (message.TryGetProperty("method", out var method))
                {
                    var parameters = message.GetProperty("params");
                    if (method.GetString() == "cancel" && JsonElement.DeepEquals(parameters.GetProperty("id"), runId))
                    {
                        // Wait for the recorded outcome even when cancellation races completion.
                        if (!canceled)
                        {
                            await SendAsync(output, new { jsonrpc = "2.0", method = "execution.cancel", @params = new { requestId } });
                            canceled = true;
                        }

                        continue;
                    }

                    if (method.GetString() != "execution.progress" || parameters.GetProperty("requestId").GetString() != requestId)
                    {
                        throw new ContractValidationException("Unexpected hosted notification.");
                    }

                    var payload = parameters.GetProperty("event");
                    if (payload.ValueKind != JsonValueKind.Object)
                    {
                        throw new ContractValidationException("Expected an event object.");
                    }

                    if (!remediation)
                    {
                        ValidateProgress(payload.Deserialize<ExecutionEvent>(Wire)!);
                    }

                    await SendAsync(output, new
                    {
                        jsonrpc = "2.0",
                        method = remediation ? "remediation.progress" : "scan.progress",
                        @params = new { id = runId, @event = payload },
                    });
                    continue;
                }

                if (message.GetProperty("id").GetString() != requestId)
                {
                    throw new ContractValidationException("Unexpected execution response identifier.");
                }

                if (message.TryGetProperty("error", out var error))
                {
                    throw new ExecutionException(error.Deserialize<ExecutionError>(Wire)!.Message);
                }

                return message.GetProperty("result").Deserialize<ExecutionReceipt>(Wire)
                    ?? throw new ContractValidationException("Missing execution receipt.");
            }
        }

        private static void ValidateProgress(ExecutionEvent item)
        {
            if (item.Type == "progress" && item.Progress is { } progress && item.Activity == null
                && !string.IsNullOrWhiteSpace(progress.Phase) && progress.FilesCompleted >= 0 && progress.FilesCompleted <= progress.FilesTotal)
            {
                return;
            }

            if (item.Type == "activity" && item.Progress == null && item.Activity is { } activity
                && activity.Status is "running" or "completed" or "failed"
                && activity.Kind is "command" or "tool" or "reasoning" or "message")
            {
                return;
            }

            throw new ContractValidationException("Invalid hosted scan event.");
        }
    }
}
