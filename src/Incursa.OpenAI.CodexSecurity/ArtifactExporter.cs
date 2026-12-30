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
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.CodexSecurity;

public enum ArtifactFormat
{
    Json,
    Sarif,
    Markdown,
    Csv,
    Summary,
}

public static class ArtifactExporter
{
    public static async Task<ScanResult> LoadAsync(string directory, CancellationToken cancellationToken = default)
    {
        var path = RepositoryPaths.Existing(directory, "findings.json");
        var bytes = await File.ReadAllBytesAsync(path, cancellationToken);
        var document = ExternalFindings.Import(new UTF8Encoding(false, true).GetString(bytes), ImportFormat.Native);
        ScanManifest? manifest = null;
        if (File.Exists(Path.Combine(directory, "scan-manifest.json")))
        {
            var manifestPath = RepositoryPaths.Existing(directory, "scan-manifest.json");
            manifest = SecurityJson.Deserialize<ScanManifest>(await File.ReadAllTextAsync(manifestPath, cancellationToken));
            var digest = Convert.ToHexStringLower(SHA256.HashData(bytes));
            if (manifest.Scan.Artifacts.Any(a => a == null))
            {
                throw new ContractValidationException("Invalid scan artifact.");
            }

            var entries = manifest.Scan.Artifacts.Where(a => a.Path == "findings.json").ToArray();
            if (manifest.DocumentType != "codex-security.scan-manifest" || manifest.SchemaVersion != "1.0"
                || manifest.Scan.FindingsRef != "findings.json" || manifest.Scan.Id != document.ScanId
                || entries.Length != 1 || (entries[0].Sha256 != digest && entries[0].Sha256 != "sha256:" + digest))
            {
                throw new ContractValidationException("Manifest and findings do not match.");
            }
        }

        return new(document, manifest, Path.GetFullPath(directory), ThreatModel: manifest?.Scan.ThreatModel);
    }

    public static string ExportArtifact(FindingsDocument document, ArtifactFormat format = ArtifactFormat.Sarif) =>
        ExportArtifact(new ScanResult(document), format);

    public static string ExportArtifact(ScanResult result, ArtifactFormat format = ArtifactFormat.Sarif)
    {
        var document = result.Findings;
        document.Validate();
        return format switch
        {
            ArtifactFormat.Json => SecurityJson.Serialize(document) + "\n",
            ArtifactFormat.Sarif => Sarif(result),
            ArtifactFormat.Csv => Csv(document.Findings, result.Manifest?.Scan.Mode == "deep_repository"),
            ArtifactFormat.Summary => Summary(document),
            ArtifactFormat.Markdown => Markdown(document),
            _ => throw new ConfigurationException("Unsupported export format."),
        };
    }

    public static string ExportThreatModel(ScanResult result)
    {
        var model = result.ThreatModel ?? result.Manifest?.Scan.ThreatModel;
        return model?.Content ?? (model?.Summary != null ? "# Threat model\n\n" + model.Summary + "\n" : throw new ContractValidationException("Missing threat model."));
    }

    private static string Summary(FindingsDocument document) =>
        $"{document.ScanId} — {document.Findings.Count} findings\n" +
        string.Join("\n", Enum.GetValues<SeverityLevel>().Reverse()
            .Select(level => $"{level} {document.Findings.Count(f => f.Severity.Level == level)}")) + "\n";

    private static string Markdown(FindingsDocument document)
    {
        var output = new StringBuilder("# Findings\n");
        foreach (var f in document.Findings)
        {
            output.Append("\n## ").Append(f.Title).Append("\n\n").Append(f.Severity.Level)
                .Append(" · ").Append(f.RuleId).Append("\n\n").Append(f.Summary).Append("\n\n");
            if (f.AttackPath is { ValueKind: JsonValueKind.Object } attack)
            {
                var reproduction = ReadSummary(attack);
                var reachability = attack.TryGetProperty("reachability", out var reach) ? ReadSummary(reach) : null;
                if (reproduction != null && reachability != null && reproduction != reachability)
                {
                    output.Append("**Reproduction summary**\n\n").Append(reproduction).Append("\n\n");
                }

                if ((reachability ?? reproduction) is { } summary)
                {
                    output.Append("**Reachability**\n\n").Append(summary).Append("\n\n");
                }
            }

            foreach (var location in f.Locations)
            {
                output.Append("- ").Append(location.Path).Append(' ').Append(location.StartLine).Append('\n');
            }

            output.Append("\n**Remediation**\n\n").Append(f.Remediation).Append('\n');
        }

        return output.ToString();
    }

    private static string? ReadSummary(JsonElement section) =>
        section.ValueKind == JsonValueKind.Object && section.TryGetProperty("summary", out var value)
        && value.ValueKind == JsonValueKind.String && value.GetString()?.Trim() is { Length: > 0 } summary
            ? summary
            : null;

    private static string Cell(string value)
    {
        if (Regex.IsMatch(value, @"^(?:['\t\r\n]|[\s\u001c-\u001f]*[=+\-@＝＋－＠])"))
        {
            value = "'" + value;
        }

        return value.IndexOfAny([',', '"', '\r', '\n']) < 0 ? value : "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    private static string? Candidate(Finding f) => f.Extensions?.GetValueOrDefault("candidateId").GetStringValue()
        ?? f.Extensions?.GetValueOrDefault("reportId").GetStringValue();

    private static string? GetStringValue(this JsonElement element) => element.ValueKind == JsonValueKind.String ? element.GetString() : null;

    private static string Csv(IReadOnlyList<Finding> findings, bool deep)
    {
        deep |= findings.Any(f => Candidate(f) != null);
        var output = new StringBuilder("occurrence_id,finding_id,");
        if (deep)
        {
            output.Append("candidate_id,");
        }

        output.Append("title,summary,severity,confidence,status,close_reason,note,remediation,path,start_line,end_line\r\n");
        foreach (var f in findings)
        {
            var location = f.PrimaryLocation;
            var cells = new List<string> { f.OccurrenceId, f.FindingId };
            if (deep)
            {
                cells.Add(Candidate(f) ?? string.Empty);
            }

            cells.AddRange(
            [
                f.Title, f.Summary, f.Severity.Level.ToString().ToLowerInvariant(),
                f.Confidence?.Level.ToString().ToLowerInvariant() ?? string.Empty, "open", string.Empty, string.Empty, f.Remediation,
                location?.Path ?? string.Empty, location?.StartLine.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                (location?.EndLine ?? location?.StartLine)?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
            ]);
            output.AppendJoin(',', cells.Select(Cell)).Append("\r\n");
        }

        return output.ToString();
    }

    private static decimal Score(Finding f) => f.Severity.Score ?? f.Severity.Level switch
    {
        SeverityLevel.Critical => 9.5m,
        SeverityLevel.High => 8,
        SeverityLevel.Medium => 5,
        SeverityLevel.Low => 2,
        _ => 0,
    };

    private static object Rule(IGrouping<string, Finding> group)
    {
        var score = group.Max(Score);
        var tags = new SortedSet<string>(StringComparer.Ordinal) { "security" };
        foreach (var finding in group)
        {
            if (finding.Taxonomy is { } taxonomy)
            {
                tags.Add(taxonomy.Category);
                foreach (var cwe in taxonomy.Cwe)
                {
                    if (cwe.StartsWith("CWE-", StringComparison.OrdinalIgnoreCase) && int.TryParse(cwe.AsSpan(4), out var id) && id > 0)
                    {
                        tags.Add($"external/cwe/cwe-{id:D3}");
                    }
                }
            }
        }

        var properties = new Dictionary<string, object> { ["tags"] = tags };
        if (score > 0)
        {
            properties["security-severity"] = score.ToString(CultureInfo.InvariantCulture);
        }

        var help = string.Join("\n\n", group.Select(f => f.Remediation).Where(s => s.Length > 0).Distinct());
        return new
        {
            id = group.Key,
            name = group.Key,
            shortDescription = new { text = group.First().Title },
            help = help.Length == 0 ? null : new { text = help },
            properties,
        };
    }

    private static string Sarif(ScanResult result)
    {
        var ordered = result.Findings.Findings.OrderBy(f => f.OccurrenceId, StringComparer.Ordinal).ToArray();
        var groups = ordered.GroupBy(f => f.RuleId).OrderBy(g => g.Key, StringComparer.Ordinal).ToArray();
        var indexes = groups.Select((group, index) => (group.Key, index)).ToDictionary(x => x.Key, x => x.index);
        var results = ordered.Select(f => new
        {
            f.RuleId,
            ruleIndex = indexes[f.RuleId],
            level = f.Severity.Level >= SeverityLevel.High ? "error" : f.Severity.Level == SeverityLevel.Medium ? "warning" : "note",
            message = new { text = $"{f.Title}\n\n{f.Summary}\n\nRemediation\n{f.Remediation}" },
            locations = f.Locations.OrderByDescending(l => l == f.PrimaryLocation)
                .DistinctBy(l => (l.Path, l.StartLine, l.EndLine ?? l.StartLine)).Select(l => new
                {
                    physicalLocation = new
                    {
                        artifactLocation = new { uri = string.Join('/', l.Path.Split('/').Select(Uri.EscapeDataString)) },
                        region = new { l.StartLine, endLine = l.EndLine ?? l.StartLine },
                    },
                    message = l.Role == null ? null : new { text = l.Role },
                }),
            partialFingerprints = new Dictionary<string, string> { ["codexSecurity/v1"] = Deduplication.Fingerprint(f) },
            properties = new
            {
                f.FindingId,
                f.OccurrenceId,
                severity = f.Severity.Level,
                category = f.Taxonomy?.Category,
                confidence = f.Confidence?.Level,
                candidateId = Candidate(f),
            },
        });
        var scan = result.Manifest?.Scan;
        var run = new
        {
            tool = new { driver = new { name = "Codex Security", version = scan?.Producer.Version ?? CodexSecurityClient.Version, rules = groups.Select(Rule) } },
            results,
            properties = new { codexSecurityScanId = result.Findings.ScanId, codexSecuritySchemaVersion = result.Findings.SchemaVersion, codexSecurityTargetKind = scan?.Target.Kind },
            invocations = scan == null ? null : new[] { new { executionSuccessful = scan.Status == "completed" } },
        };
        return SecurityJson.Serialize(new Dictionary<string, object>
        {
            ["$schema"] = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
            ["version"] = "2.1.0",
            ["runs"] = new[] { run },
        }) + "\n";
    }
}
