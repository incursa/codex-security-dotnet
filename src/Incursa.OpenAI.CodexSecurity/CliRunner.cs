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

using System.ComponentModel;
using System.Diagnostics;

namespace Incursa.OpenAI.CodexSecurity;

public sealed record CliInvocation(string Executable, IReadOnlyList<string> Arguments, string WorkingDirectory);

public sealed record CliResult(int ExitCode, string StandardOutput, string StandardError);

public interface ICodexSecurityCliRunner
{
    Task<CliResult> RunAsync(CliInvocation invocation, CancellationToken cancellationToken = default);
}

public sealed class CodexSecurityCliRunner : ICodexSecurityCliRunner
{
    public async Task<CliResult> RunAsync(CliInvocation invocation, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var start = new ProcessStartInfo(invocation.Executable)
        {
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            RedirectStandardInput = true,
            WorkingDirectory = invocation.WorkingDirectory,
        };
        foreach (var argument in invocation.Arguments)
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment["CODEX_SECURITY_DOTNET_CHILD"] = "1";
        using var process = new Process { StartInfo = start };
        try
        {
            process.Start();
        }
        catch (Win32Exception ex)
        {
            throw new ExecutionException($"Cannot launch {start.FileName}. Check the executable path.", inner: ex);
        }

        process.StandardInput.Close();
        var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        try
        {
            await process.WaitForExitAsync(cancellationToken);
            return new(process.ExitCode, await stdout, await stderr);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // The child exited between cancellation and termination.
            }

            await process.WaitForExitAsync(CancellationToken.None);
            throw;
        }
    }

    internal static async Task<string> ReadRevisionAsync(string directory, CancellationToken cancellationToken)
    {
        var result = await new CodexSecurityCliRunner().RunAsync(
            new("git", ["rev-parse", "--verify", "HEAD^{commit}"], directory), cancellationToken);
        return result.ExitCode == 0 ? result.StandardOutput.Trim() : string.Empty;
    }
}
