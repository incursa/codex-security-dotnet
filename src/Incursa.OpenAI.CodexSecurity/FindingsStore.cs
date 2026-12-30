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
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Incursa.OpenAI.CodexSecurity;

public static class RecordHash
{
    public static string Sha256(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    public static string Compute<T>(T value)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            Write(writer, JsonSerializer.SerializeToElement(value, SecurityJson.Options));
        }

        return Convert.ToHexStringLower(SHA256.HashData(stream.GetBuffer().AsSpan(0, (int)stream.Length)));
    }

    private static void Write(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var property in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(property.Name);
                    Write(writer, property.Value);
                }

                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    Write(writer, item);
                }

                writer.WriteEndArray();
                break;
            default:
                element.WriteTo(writer);
                break;
        }
    }
}

public sealed record FindingRecord(string RepositoryId, string ScanId, Finding Finding, string Sha256);

public sealed record DuplicateGroup(Finding Representative, IReadOnlyList<Finding> Duplicates);

public interface IFindingEmbedder
{
    Task<ReadOnlyMemory<float>> EmbedAsync(Finding finding, CancellationToken cancellationToken = default);
}

public static class Deduplication
{
    public static string Fingerprint(Finding finding) =>
        !string.IsNullOrWhiteSpace(finding.Fingerprints?.Primary)
            ? finding.Fingerprints.Primary
            : RecordHash.Compute(new
            {
                finding.RuleId,
                finding.Identity,
                finding.Title,
                finding.Locations,
                finding.Provenance,
            });

    public static IReadOnlyList<DuplicateGroup> DeduplicateRecords(IEnumerable<Finding> findings) =>
        findings.GroupBy(f => (f.Provenance?.Source, f.Fingerprints?.Algorithm, Key: Fingerprint(f)))
            .Select(group => group.OrderByDescending(f => f.Severity.Level).ThenBy(f => f.OccurrenceId, StringComparer.Ordinal).ToArray())
            .Select(sorted => new DuplicateGroup(sorted[0], sorted[1..]))
            .ToArray();

    public static async Task<IReadOnlyList<Finding>> FindPotentialDuplicatesAsync(Finding query,
        IEnumerable<Finding> candidates, IFindingEmbedder embedder, double threshold = 0.95, CancellationToken cancellationToken = default)
    {
        if (threshold is < -1 or > 1 || !double.IsFinite(threshold))
        {
            throw new ArgumentOutOfRangeException(nameof(threshold));
        }

        var input = await embedder.EmbedAsync(query, cancellationToken);
        var matches = new List<(Finding Candidate, double Score)>();
        foreach (var candidate in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var vector = await embedder.EmbedAsync(candidate, cancellationToken);
            var score = Cosine(input.Span, vector.Span);
            if (score >= threshold)
            {
                matches.Add((candidate, score));
            }
        }

        return matches.OrderByDescending(x => x.Score).Select(x => x.Candidate).ToArray();
    }

    private static double Cosine(ReadOnlySpan<float> a, ReadOnlySpan<float> b)
    {
        if (a.Length != b.Length)
        {
            throw new ContractValidationException("Incompatible embedding dimensions.");
        }

        double sum = 0, left = 0, right = 0;
        for (var i = 0; i < a.Length; i++)
        {
            sum += (double)a[i] * b[i];
            left += (double)a[i] * a[i];
            right += (double)b[i] * b[i];
        }

        var score = sum / Math.Sqrt(left * right);
        return double.IsFinite(score) ? score : throw new ContractValidationException("Invalid or zero embedding.");
    }
}

public interface IFindingsStore
{
    Task<int> InsertAsync(string repositoryId, FindingsDocument document, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<FindingRecord>> ListAsync(string repositoryId, int offset = 0, int limit = 100,
        CancellationToken cancellationToken = default);
}

public sealed class LocalFindingsStore : IFindingsStore
{
    private readonly string root;

    public LocalFindingsStore(string directory)
    {
        root = Path.GetFullPath(directory);
        RepositoryPaths.ValidateOutput(root);
    }

    public async Task<int> InsertAsync(string repositoryId, FindingsDocument document, CancellationToken cancellationToken = default)
    {
        document.Validate();
        var folder = Folder(repositoryId);
        const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous,
        };
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(folder);
        }
        else
        {
            options.UnixCreateMode = owner;
            Directory.CreateDirectory(folder, owner | UnixFileMode.UserExecute);
        }

        var inserted = 0;
        foreach (var finding in document.Findings)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var record = new FindingRecord(repositoryId, document.ScanId, finding, RecordHash.Compute(finding));
            var path = Path.Combine(folder, Key(record));
            var temp = Path.Combine(folder, Path.GetRandomFileName());
            var file = new FileStream(temp, options);
            try
            {
                await using (file)
                {
                    await JsonSerializer.SerializeAsync(file, record, SecurityJson.Options, cancellationToken);
                }

                try
                {
                    Publish(temp, path);
                    inserted++;
                }
                catch (IOException) when (File.Exists(path))
                {
                    await ReadAsync(path, repositoryId, cancellationToken);
                }
            }
            finally
            {
                File.Delete(temp);
            }
        }

        return inserted;
    }

    public async Task<IReadOnlyList<FindingRecord>> ListAsync(string repositoryId, int offset = 0, int limit = 100,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        cancellationToken.ThrowIfCancellationRequested();
        var folder = Folder(repositoryId);
        var records = new List<FindingRecord>();
        if (Directory.Exists(folder))
        {
            foreach (var file in Directory.EnumerateFiles(folder, "*.json").Order(StringComparer.Ordinal).Skip(offset).Take(limit))
            {
                records.Add(await ReadAsync(file, repositoryId, cancellationToken));
            }
        }

        return records;
    }

    private static void Publish(string temp, string path)
    {
        if (OperatingSystem.IsWindows())
        {
            File.Move(temp, path);
            return;
        }

        // Unix File.Move can check for absence and then rename over a concurrent insert.
        // link creates the destination atomically. The caller always removes the temporary name.
        if (Link(temp, path) != 0)
        {
            throw new IOException($"Could not publish finding at '{path}'.", new Win32Exception(Marshal.GetLastPInvokeError()));
        }
    }

    [DllImport("libc", EntryPoint = "link", SetLastError = true)]
    private static extern int Link(string source, string destination);

    private static string Key(FindingRecord record) => RecordHash.Compute(new { record.ScanId, record.Sha256 }) + ".json";

    private static async Task<FindingRecord> ReadAsync(string path, string repositoryId, CancellationToken cancellationToken)
    {
        var record = SecurityJson.Deserialize<FindingRecord>(await File.ReadAllTextAsync(path, cancellationToken));
        record.Finding.Validate();
        if (record.RepositoryId != repositoryId || record.Sha256 != RecordHash.Compute(record.Finding) || Key(record) != Path.GetFileName(path))
        {
            throw new ContractValidationException("Stored finding identity or digest mismatch.");
        }

        return record;
    }

    private string Folder(string repositoryId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(repositoryId);
        return Path.Combine(root, RecordHash.Sha256(repositoryId));
    }
}
