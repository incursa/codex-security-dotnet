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

using System.Security.Cryptography;

namespace Incursa.OpenAI.CodexSecurity;

public sealed record HostedArtifact(string Path, string Sha256, long Bytes);

internal static class HostedArtifacts
{
    internal static async Task<IReadOnlyList<HostedArtifact>> VerifyAsync(ScanExecutionRequest request)
    {
        var directory = request.Runtime.OutputDirectory!;
        RepositoryPaths.CheckOutput(request.Repository, directory);
        var manifestPath = RepositoryPaths.Existing(directory, "scan-manifest.json");
        var manifest = await DigestAsync("scan-manifest.json", manifestPath);
        var result = await ArtifactExporter.LoadAsync(directory);
        var scan = result.Manifest?.Scan ?? throw new ContractValidationException("Missing hosted scan manifest.");
        var target = scan.Target;
        var diff = request.BaseRevision != null;
        if (scan.Id != request.ScanId || scan.Status != "completed"
            || (diff ? target.HeadRevision : target.Revision) != request.Revision
            || (diff && (target.Kind != "git_diff" || target.BaseRevision != request.BaseRevision))
            || !scan.Scope.IncludePaths.Order(StringComparer.Ordinal).SequenceEqual(request.Scope.Paths)
            || !scan.Scope.ExcludePaths.Order(StringComparer.Ordinal).SequenceEqual(request.Scope.ExcludePaths ?? []))
        {
            throw new ContractValidationException("Hosted scan artifacts do not match the requested scan, revision or scope.");
        }

        var artifacts = new SortedDictionary<string, HostedArtifact>(StringComparer.Ordinal)
        {
            [manifest.Path] = manifest,
        };
        foreach (var item in scan.Artifacts)
        {
            var name = RepositoryPaths.Normalize(item.Path, false);
            if (name != item.Path || artifacts.ContainsKey(name))
            {
                throw new ContractValidationException("Duplicate or noncanonical artifact path.");
            }

            var digest = await DigestAsync(name, RepositoryPaths.Existing(directory, name));
            if (item.Sha256 != digest.Sha256 && item.Sha256 != "sha256:" + digest.Sha256)
            {
                throw new ContractValidationException($"Unexpected artifact digest for {name}.");
            }

            artifacts.Add(name, digest);
        }

        if (!artifacts.ContainsKey("report.md"))
        {
            artifacts.Add("report.md", await DigestAsync("report.md", RepositoryPaths.Existing(directory, "report.md")));
        }

        if (manifest != await DigestAsync(manifest.Path, manifestPath))
        {
            throw new ContractValidationException("Manifest changed during verification.");
        }

        return artifacts.Values.ToArray();
    }

    private static async Task<HostedArtifact> DigestAsync(string name, string path)
    {
        await using var file = File.OpenRead(path);
        var digest = await SHA256.HashDataAsync(file);
        return new(name, Convert.ToHexStringLower(digest), file.Position);
    }
}
