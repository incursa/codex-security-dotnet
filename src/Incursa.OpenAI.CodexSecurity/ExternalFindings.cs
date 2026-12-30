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
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.CodexSecurity;

public enum ImportFormat
{
    Auto,
    Native,
    Sarif,
    GitHub,
    Dependabot,
    Semgrep,
    OpenGrep,
    Trivy,
    Snyk,
    Wiz,
    External,
}

public static class ExternalFindings
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static async Task<FindingsDocument> ImportFileAsync(string path, ImportFormat format = ImportFormat.Auto,
        CancellationToken cancellationToken = default)
    {
        var bytes = await File.ReadAllBytesAsync(path, cancellationToken);
        Encoding encoding = bytes switch
        {
            [0xff, 0xfe, ..] => new UnicodeEncoding(false, true, true),
            [0xfe, 0xff, ..] => new UnicodeEncoding(true, true, true),
            _ => StrictUtf8,
        };
        try
        {
            return Import(encoding.GetString(bytes), format);
        }
        catch (DecoderFallbackException ex)
        {
            throw new ContractValidationException($"Scanner report is not valid {encoding.WebName}.", ex);
        }
    }

    public static FindingsDocument Import(string json, ImportFormat format = ImportFormat.Auto, string? scanId = null)
    {
        try
        {
            if (scanId != null && string.IsNullOrWhiteSpace(scanId))
            {
                throw new ContractValidationException("Expected a nonempty scan identifier.");
            }

            var root = SecurityJson.Deserialize<JsonElement>(json.TrimStart('\uFEFF'));
            if (format == ImportFormat.Auto)
            {
                format = Detect(root);
            }

            if (format == ImportFormat.Native && root.Get("findings").ValueKind == JsonValueKind.Object)
            {
                root = root.Get("findings");
            }

            if (format == ImportFormat.Native && (root.Has("documentType") || root.Has("schemaVersion")))
            {
                var native = root.Deserialize<FindingsDocument>(SecurityJson.Options)!;
                native.Validate();
                return scanId == null ? native : native with { ScanId = scanId };
            }

            var id = scanId ?? root.Text("scanId") ?? "import-" + RecordHash.Compute(root)[..20];
            var items = format switch
            {
                ImportFormat.Native => Native(root),
                ImportFormat.Sarif => Sarif(root),
                ImportFormat.GitHub or ImportFormat.Dependabot => Alerts(root, format),
                ImportFormat.Semgrep or ImportFormat.OpenGrep => Semgrep(root, format),
                ImportFormat.Trivy => Trivy(root),
                ImportFormat.Snyk => Snyk(root),
                ImportFormat.Wiz => Wiz(root),
                ImportFormat.External => External(root),
                _ => throw new ContractValidationException("Unsupported findings format."),
            };
            var document = new FindingsDocument(id, items.ToArray());
            document.Validate();
            return document;
        }
        catch (JsonException ex)
        {
            throw new ContractValidationException($"Invalid findings JSON: {ex.Message}", ex);
        }
    }

    private static ImportFormat Detect(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array && root.GetArrayLength() == 0)
        {
            return ImportFormat.Native;
        }

        var first = root.ValueKind == JsonValueKind.Array ? root.Items().FirstOrDefault() : root;
        if (first.Has("runs"))
        {
            return ImportFormat.Sarif;
        }

        if (first.Has("Results"))
        {
            return ImportFormat.Trivy;
        }

        if (first.Has("vulnerabilities"))
        {
            return ImportFormat.Snyk;
        }

        if (first.Has("security_advisory"))
        {
            return ImportFormat.Dependabot;
        }

        if (first.Has("most_recent_instance") || first.Has("alerts"))
        {
            return ImportFormat.GitHub;
        }

        if (first.Has("results"))
        {
            return ImportFormat.Semgrep;
        }

        if (first.Has("vulnerableAsset") || first.Get("data").Has("vulnerabilityFindings"))
        {
            return ImportFormat.Wiz;
        }

        if (first.Has("items") || first.Has("source_finding_id"))
        {
            return ImportFormat.External;
        }

        if (first.Has("findings") || first.Has("findingId"))
        {
            return ImportFormat.Native;
        }

        throw new ContractValidationException("Cannot detect findings format. Specify the source format.");
    }

    private static IEnumerable<Finding> Native(JsonElement root)
    {
        return Rows(root, "findings").Select(item => item.Deserialize<Finding>(SecurityJson.Options)
            ?? throw new ContractValidationException("Invalid native finding."));
    }

    private static IEnumerable<Finding> Sarif(JsonElement root)
    {
        if (root.Text("version") != "2.1.0")
        {
            throw new ContractValidationException("Expected SARIF 2.1.0.");
        }

        foreach (var run in root.Get("runs").Items())
        {
            var driver = run.Get("tool").Get("driver");
            var rules = driver.Get("rules").Items(true).ToArray();
            var byId = rules.Where(r => r.Has("id")).GroupBy(r => r.Required("id")).ToDictionary(g => g.Key, g => g.First());
            if (run.ValueKind != JsonValueKind.Object || !run.Has("results"))
            {
                throw new ContractValidationException("Missing SARIF results.");
            }

            foreach (var result in run.Get("results").Items())
            {
                var index = result.Number("ruleIndex") ?? -1;
                JsonElement rule = index >= 0 && index < rules.Length ? rules[index] : default;
                var id = result.Text("ruleId") ?? rule.Text("id") ?? "unspecified";
                if (byId.TryGetValue(id, out var named))
                {
                    rule = named;
                }

                var properties = result.Get("properties");
                var message = result.Get("message").Text("text") ?? result.Get("message").Required("markdown");
                var score = rule.Get("properties").Score("security-severity");
                var level = properties.Text("severity") ?? (score == null ? result.Text("level") ?? rule.Get("defaultConfiguration").Text("level") ?? "warning" : null);
                var locations = result.Get("locations").Items(true).Select(l =>
                {
                    var physical = l.Get("physicalLocation");
                    var artifact = physical.Get("artifactLocation");
                    var uri = artifact.Text("uri");
                    if (uri == null && artifact.Number("index") is int position && position >= 0)
                    {
                        uri = run.Get("artifacts").Items().ElementAtOrDefault(position).Get("location").Text("uri");
                    }

                    var region = physical.Get("region");
                    return uri == null ? null : Location(Uri.UnescapeDataString(uri), region.Number("startLine"), region.Number("endLine"));
                }).OfType<FindingLocation>().ToArray();
                var fingerprint = result.Get("partialFingerprints").Text("codexSecurity/v1")
                    ?? result.Get("partialFingerprints").Text("primaryLocationLineHash");
                var finding = Create("sarif", properties.Text("findingId") ?? result.Text("guid"), id,
                    rule.Get("shortDescription").Text("text") ?? message, message, level, locations,
                    rule.Get("help").Text("text"), score, rule.Get("properties").Get("tags"));
                yield return finding with
                {
                    FindingId = properties.Text("findingId") ?? finding.FindingId,
                    OccurrenceId = properties.Text("occurrenceId") ?? finding.OccurrenceId,
                    Fingerprints = fingerprint == null ? finding.Fingerprints : new(fingerprint, "sarif/" + driver.Text("name")),
                };
            }
        }
    }

    private static IEnumerable<Finding> Alerts(JsonElement root, ImportFormat format)
    {
        foreach (var alert in Rows(root, "alerts"))
        {
            var id = alert.Required("number");
            if (format == ImportFormat.Dependabot || alert.Has("security_advisory"))
            {
                var advisory = alert.Get("security_advisory");
                var dependency = alert.Get("dependency");
                var package = dependency.Get("package").Required("name");
                var version = alert.Get("security_vulnerability").Get("first_patched_version").Text("identifier");
                yield return Create("dependabot", id, advisory.Text("ghsa_id") ?? advisory.Required("cve_id"),
                    advisory.Text("summary") ?? package, advisory.Text("description"), advisory.Text("severity"),
                    OptionalPath(dependency.Text("manifest_path")), version == null ? null : $"Update {package} to {version}.",
                    advisory.Get("cvss").Score("score"), advisory.Get("cwes"), package);
            }
            else
            {
                var rule = alert.Get("rule");
                var instance = alert.Get("most_recent_instance");
                var location = instance.Get("location");
                yield return Create("github", id, rule.Required("id"), rule.Text("description") ?? rule.Required("id"),
                    instance.Get("message").Text("text"), rule.Text("security_severity_level") ?? rule.Text("severity"),
                    [Location(location.Required("path"), location.Number("start_line"), location.Number("end_line"))],
                    rule.Text("help"), weaknesses: rule.Get("tags"));
            }
        }
    }

    private static IEnumerable<Finding> Semgrep(JsonElement root, ImportFormat format)
    {
        foreach (var row in root.Get("results").Items())
        {
            var extra = row.Get("extra");
            var metadata = extra.Get("metadata");
            if (metadata.Text("product") is not (null or "sast") || extra.Has("sca_info") || extra.Has("historical_info")
                || extra.Text("validation_state") is not (null or "NO_VALIDATOR"))
            {
                throw new ContractValidationException("Only code analysis results are supported.");
            }

            var check = row.Required("check_id");
            var message = extra.Required("message");
            var line = row.Get("start").Number("line") ?? throw new ContractValidationException("Missing start line.");
            var end = row.Get("end").Number("line");
            if (line == end && row.Get("start").Number("col") > row.Get("end").Number("col"))
            {
                throw new ContractValidationException("Reversed source range.");
            }

            yield return Create(format == ImportFormat.Semgrep ? "semgrep" : "opengrep",
                extra.Text("fingerprint") is "requires login" ? null : extra.Text("fingerprint"),
                check, message, message, extra.Text("severity"),
                [Location(row.Required("path"), line, end)], extra.Text("fix"), weaknesses: metadata.Get("cwe"));
        }
    }

    private static IEnumerable<Finding> Trivy(JsonElement root)
    {
        foreach (var result in root.Get("Results").Items())
        {
            foreach (var row in result.Get("Vulnerabilities").Items(true))
            {
                var id = row.Required("VulnerabilityID");
                var package = row.Required("PkgName");
                var version = row.Text("FixedVersion");
                var target = result.Text("Class") == "os-pkgs" ? null : result.Text("Target");
                yield return Create("trivy", null, id, row.Text("Title") ?? $"{id} in {package}", row.Text("Description"),
                    row.Text("Severity"), OptionalPath(target), version == null ? null : $"Update {package} to {version}.",
                    weaknesses: row.Get("CweIDs"), package: package, installed: row.Text("InstalledVersion"));
            }

            foreach (var row in result.Get("Misconfigurations").Items(true))
            {
                if (row.Text("Status") == "PASS")
                {
                    continue;
                }

                var cause = row.Get("CauseMetadata");
                yield return Create("trivy", null, row.Required("ID"), row.Required("Title"), row.Text("Message"),
                    row.Text("Severity"), [Location(result.Required("Target"), cause.Number("StartLine"), cause.Number("EndLine"))],
                    row.Text("Resolution"));
            }
        }
    }

    private static IEnumerable<Finding> Snyk(JsonElement root)
    {
        foreach (var project in Rows(root, null))
        {
            foreach (var item in project.Get("vulnerabilities").Items())
            {
                var package = item.Text("packageName") ?? item.Required("name");
                var fixes = item.Get("fixedIn").Items(true).Select(v => v.ToString()).ToArray();
                var id = item.Required("id");
                var identifiers = item.Get("identifiers");
                var advisoryIds = new[] { "CVE", "GHSA" }.Select(key => identifiers.Get(key))
                    .Where(values => values.ValueKind == JsonValueKind.Array)
                    .SelectMany(values => values.EnumerateArray())
                    .Where(value => value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(value.GetString()))
                    .Select(value => value.GetString()!).Prepend(id).Distinct(StringComparer.Ordinal).ToArray();
                yield return Create("snyk", null, id, item.Required("title"), item.Text("description"),
                    item.Text("severity"), OptionalPath(project.Text("displayTargetFile") ?? project.Text("targetFile")),
                    fixes.Length == 0 ? null : $"Update {package} to {string.Join(", ", fixes)}.",
                    item.Score("cvssScore"), identifiers.Get("CWE"), package, item.Text("version"), advisoryIds);
            }
        }
    }

    private static IEnumerable<Finding> Wiz(JsonElement root)
    {
        var nodes = root.Get("data").Get("vulnerabilityFindings").Get("nodes");
        foreach (var item in nodes.HasValue() ? nodes.Items() : Rows(root, "findings"))
        {
            if (item.Has("source_finding_id"))
            {
                yield return ExternalItem(item, "wiz");
                continue;
            }

            var asset = item.Get("vulnerableAsset");
            asset.Required("id");
            if (item.Text("detectionMethod") == "EXTERNAL_NETWORK_SCAN")
            {
                throw new ContractValidationException("Expected Wiz package findings.");
            }

            var package = item.Required("detailedName");
            var repository = asset.Text("type") == "REPOSITORY_BRANCH" || asset.Text("nativeType") == "github#repositoryBranch";
            var path = repository ? item.Text("locationPath")?.TrimStart('/') : null;
            var version = item.Text("fixedVersion");
            yield return Create("wiz", item.Required("id"), item.Required("name"), item.Text("title") ?? package + " " + item.Required("name"),
                item.Text("description"), item.Text("vendorSeverity") ?? item.Text("severity"), OptionalPath(path),
                version == null ? null : $"Update {package} to {version}.", package: package, installed: item.Text("version"),
                repositoryUrl: WizRepository(asset));
        }
    }

    private static string? WizEvidenceRepository(JsonElement source)
    {
        var native = WizRepository(source.Get("vulnerableAsset"));
        if (source.Text("format") != "wiz-code-vulnerability-csv")
        {
            return native;
        }

        var row = source.Get("row");
        if (native != null || !string.Equals(row.Text("CloudPlatform")?.Trim(), "github", StringComparison.OrdinalIgnoreCase))
        {
            throw new ContractValidationException("Expected a single Wiz GitHub repository source.");
        }

        return WizRepositoryUrl(row.Required("CloudProviderURL"), true, requireTree: true);
    }

    private static string? WizRepository(JsonElement asset)
    {
        var github = asset.Text("nativeType") == "github#repositoryBranch";
        if ((!github && asset.Text("type") != "REPOSITORY_BRANCH") || !asset.Has("cloudProviderURL"))
        {
            return null;
        }

        return WizRepositoryUrl(asset.Required("cloudProviderURL"),
            github || string.Equals(asset.Text("cloudPlatform")?.Trim(), "github", StringComparison.OrdinalIgnoreCase));
    }

    private static string WizRepositoryUrl(string raw, bool github, bool requireTree = false)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var url) || url.Scheme is not ("http" or "https")
            || raw.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\') || url.UserInfo.Length != 0)
        {
            throw new ContractValidationException("Invalid Wiz repository URL.");
        }

        if (!github && url.Host != "github.com" && !url.Host.EndsWith(".ghe.com", StringComparison.OrdinalIgnoreCase))
        {
            return raw;
        }

        // Inspect the original path before URI normalization removes dot segments or explicit ports.
        var parts = raw.Split('?', '#')[0].Split('/', 6);
        if (parts.Length < 5 || parts[2].Contains('@') || !ValidRepositorySegment(parts[3]) || !ValidRepositorySegment(parts[4]))
        {
            throw new ContractValidationException("Invalid Wiz GitHub repository URL.");
        }

        var suffix = parts.Length == 6 ? parts[5] : string.Empty;
        var tree = suffix.StartsWith("tree/", StringComparison.Ordinal);
        if (requireTree && !tree)
        {
            throw new ContractValidationException("Expected a Wiz GitHub repository branch.");
        }

        if (suffix.Length > 0)
        {
            var path = tree ? suffix[5..] : suffix;
            var decoded = DecodePath(path);
            if (decoded.EndsWith('/'))
            {
                decoded = decoded[..^1];
            }

            if (decoded.Split('/').Any(segment => segment is "" or "." or ".."))
            {
                throw new ContractValidationException("Invalid Wiz repository branch path.");
            }
        }

        return string.Join('/', parts.Take(5));
    }

    private static bool ValidRepositorySegment(string value)
    {
        var segment = DecodePath(value);
        var name = segment.EndsWith(".git", StringComparison.OrdinalIgnoreCase) ? segment[..^4] : segment;
        return name is not ("" or "." or "..") && segment.Trim() == segment
            && segment.IndexOfAny(['/', '?', '#']) < 0 && !Regex.IsMatch(segment, "%[0-9a-fA-F]{2}");
    }

    private static string DecodePath(string path)
    {
        if (Regex.IsMatch(path, "%(?![0-9a-fA-F]{2})"))
        {
            throw new ContractValidationException("Invalid Wiz repository escape.");
        }

        string decoded;
        try
        {
            decoded = Regex.Replace(path, "(?:%[0-9a-fA-F]{2})+", match =>
                StrictUtf8.GetString(Convert.FromHexString(match.Value.Replace("%", string.Empty))));
        }
        catch (DecoderFallbackException ex)
        {
            throw new ContractValidationException("Invalid Wiz repository path encoding.", ex);
        }

        if (decoded.Any(c => char.IsControl(c) || c == '\\'))
        {
            throw new ContractValidationException("Invalid Wiz repository path encoding.");
        }

        return decoded;
    }

    private static IEnumerable<Finding> External(JsonElement root)
    {
        var provider = root.Get("source").Text("provider") ?? "external";
        return Rows(root, "items").Select(item => ExternalItem(item, provider));
    }

    private static Finding ExternalItem(JsonElement item, string provider)
    {
        var evidence = item.Get("evidence");
        var details = evidence.Get("details");
        var package = evidence.Get("packages").Items(true).FirstOrDefault();
        var locations = evidence.Get("locations").Items(true).Select(l =>
            Location(l.Required("path"), l.Number("line") ?? l.Number("start_line"), l.Number("end_line"))).ToArray();
        if (locations.Length == 0)
        {
            locations = OptionalPath(package.Text("manifest_path"));
        }

        var finding = Create(provider, item.Required("source_finding_id"),
            details.Get("rule").Text("id") ?? evidence.Text("rule_id") ?? "external",
            evidence.Required("title"), evidence.Text("description"), evidence.Text("severity"), locations,
            details.Text("remediation_instructions") ?? evidence.Text("remediation"),
            weaknesses: details.Has("weakness_ids") ? details.Get("weakness_ids") : evidence.Get("weakness_ids"),
            package: package.Text("name"), installed: package.Text("installed_version"),
            repositoryUrl: provider == "wiz" ? WizEvidenceRepository(evidence.Get("source_data")) : null);
        finding.Extensions!["evidence"] = evidence;
        return finding;
    }

    private static Finding Create(string source, string? externalId, string rule, string title, string? message,
        string? severity, FindingLocation[] locations, string? remediation = null, decimal? score = null,
        JsonElement weaknesses = default, string? package = null, string? installed = null,
        string[]? advisoryIds = null, string? repositoryUrl = null)
    {
        var level = severity?.ToLowerInvariant() switch
        {
            "critical" => SeverityLevel.Critical,
            "high" or "error" or "important" => SeverityLevel.High,
            "medium" or "moderate" or "warning" or "warn" => SeverityLevel.Medium,
            "low" or "minor" => SeverityLevel.Low,
            "note" when score > 0 => SeverityLevel.Low,
            "info" or "informational" or "none" => SeverityLevel.Informational,
            _ when score >= 9 => SeverityLevel.Critical,
            _ when score >= 7 => SeverityLevel.High,
            _ when score >= 4 => SeverityLevel.Medium,
            _ when score > 0 => SeverityLevel.Low,
            _ => SeverityLevel.Informational,
        };
        var cwes = Regex.Matches(weaknesses.ToString(), @"(?i)\bCWE-0*(\d+)\b")
            .Select(m => "CWE-" + m.Groups[1].Value).Distinct().ToArray();
        var hash = RecordHash.Compute(new { source, externalId, rule, locations, package, installed, title = externalId == null ? title : null });
        var id = source + "-" + hash[..24];
        return new Finding(id, id, rule, title, message ?? title, new(level, score), locations, remediation ?? string.Empty)
        {
            Identity = new(externalId ?? hash),
            Fingerprints = new(hash),
            Taxonomy = new(package == null ? "security" : "dependency", cwes),
            Provenance = new(source, externalId),
            Confidence = new(ConfidenceLevel.Medium, "Imported report, pending independent validation."),
            Extensions = new()
            {
                ["import"] = JsonSerializer.SerializeToElement(new { sourceRuleId = rule, package, installed, severity, advisoryIds, repositoryUrl }, SecurityJson.Options),
            },
        };
    }

    private static FindingLocation Location(string path, int? start = null, int? end = null) =>
        new(RepositoryPaths.Normalize(path.Replace('\\', '/'), false), start ?? 1, end);

    private static FindingLocation[] OptionalPath(string? path) => path == null ? [] : [Location(path)];

    private static IEnumerable<JsonElement> Rows(JsonElement root, string? key) =>
        root.ValueKind == JsonValueKind.Array ? root.Items() : key != null && root.Has(key) ? root.Get(key).Items() : [root];

    private static bool HasValue(this JsonElement item) => item.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined);

    private static bool Has(this JsonElement item, string key) => item.Get(key).HasValue();

    private static JsonElement Get(this JsonElement item, string key) =>
        item.ValueKind == JsonValueKind.Object && item.TryGetProperty(key, out var value) ? value : default;

    private static IEnumerable<JsonElement> Items(this JsonElement item, bool optional = false) =>
        item.ValueKind == JsonValueKind.Array ? item.EnumerateArray() : optional && !item.HasValue() ? [] : throw new ContractValidationException("Expected an array of report entries.");

    private static string? Text(this JsonElement item, string key)
    {
        var property = item.Get(key);
        return property.ValueKind is JsonValueKind.String or JsonValueKind.Number && !string.IsNullOrWhiteSpace(property.ToString()) ? property.ToString() : null;
    }

    private static string Required(this JsonElement item, string key) =>
        item.Text(key) ?? throw new ContractValidationException($"Missing required field {key}.");

    private static int? Number(this JsonElement item, string key)
    {
        var property = item.Get(key);
        if (!property.HasValue())
        {
            return null;
        }

        if (property.ValueKind != JsonValueKind.Number || !property.TryGetInt32(out var value))
        {
            throw new ContractValidationException($"Expected integer {key}.");
        }

        return value;
    }

    private static decimal? Score(this JsonElement item, string key) =>
        decimal.TryParse(item.Text(key), NumberStyles.Float, CultureInfo.InvariantCulture, out var score) ? score : null;
}
