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

public sealed class ArtifactTests
{
    [Theory]
    [InlineData("""{"results":[{"check_id":"test","path":"a.cs","start":{"line":2},"end":{"line":4},"extra":{"message":"Check","severity":"ERROR","metadata":{"cwe":["CWE-22: Path"]}}}]}""", "semgrep", "a.cs", SeverityLevel.High)]
    [InlineData("""{"Results":[{"Target":"a.lock","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"lib","InstalledVersion":"1","Severity":"CRITICAL","FixedVersion":"2"}]}]}""", "trivy", "a.lock", SeverityLevel.Critical)]
    [InlineData("""{"Results":[{"Target":"a.yml","Misconfigurations":[{"ID":"I","Title":"Test","Severity":"LOW","CauseMetadata":{"StartLine":1}}]}]}""", "trivy", "a.yml", SeverityLevel.Low)]
    [InlineData("""[{"number":1,"rule":{"id":"test","security_severity_level":"medium"},"most_recent_instance":{"location":{"path":"a.cs","start_line":11}}}]""", "github", "a.cs", SeverityLevel.Medium)]
    [InlineData("""[{"number":2,"dependency":{"package":{"name":"lib"},"manifest_path":"a.lock"},"security_advisory":{"ghsa_id":"G","summary":"Check","severity":"moderate"}}]""", "dependabot", "a.lock", SeverityLevel.Medium)]
    [InlineData("""[{"targetFile":"a.lock","vulnerabilities":[{"id":"V1","packageName":"lib","version":"1","fixedIn":["2"],"title":"Check","severity":"high"}]}]""", "snyk", "a.lock", SeverityLevel.High)]
    [InlineData("""{"data":{"vulnerabilityFindings":{"nodes":[{"id":"1","name":"CVE-1","vendorSeverity":"LOW","detailedName":"lib","locationPath":"/a.lock","vulnerableAsset":{"type":"REPOSITORY_BRANCH","id":"a"}}]}}}""", "wiz", "a.lock", SeverityLevel.Low)]
    [InlineData("""{"items":[{"source_finding_id":"f","evidence":{"title":"Check","severity":"medium","locations":[{"path":"a.cs","start_line":7}]}}]}""", "external", "a.cs", SeverityLevel.Medium)]
    public void ParsesScannerReports(string json, string source, string path, SeverityLevel severity)
    {
        var document = ExternalFindings.Import(json);
        var item = Assert.Single(document.Findings);
        Assert.Equal(source, item.Provenance!.Source);
        Assert.Equal(path, Assert.Single(item.Locations).Path);
        Assert.Equal(severity, item.Severity.Level);
        Assert.Equal(document.ScanId, ExternalFindings.Import(json).ScanId);
        Assert.Equal(RecordHash.Compute(document), RecordHash.Compute(ExternalFindings.Import(ArtifactExporter.ExportArtifact(document, ArtifactFormat.Json))));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"version":"2.0.0","runs":[]}""")]
    [InlineData("""{"results":[{"check_id":"test","extra":{"metadata":{"product":"secrets"}}}]}""")]
    [InlineData("""{"results":[{"check_id":"test","path":"../a.cs","start":{"line":1},"extra":{"message":"Check"}}]}""")]
    [InlineData("""{"results":[{"check_id":"test","path":"a.cs","start":{"line":0},"extra":{"message":"Check"}}]}""")]
    [InlineData("""{"documentType":"wrong","schemaVersion":"1.0","scanId":"s","findings":[]}""")]
    [InlineData("""{"vulnerabilities":[{"id":"1"}]}""")]
    [InlineData("""{"version":"2.1.0","runs":[{"results":[{"message":{"text":"test"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"%2e%2e/secret"}}}]}]}]}""")]
    public void RejectsInvalidFindings(string json)
    {
        Assert.ThrowsAny<CodexSecurityException>(() => ExternalFindings.Import(json));
    }

    [Fact]
    public void MapsNestedEvidenceAndPreservesPackageContext()
    {
        const string json = """
            {"source":{"provider":"partner"},"items":[{"source_finding_id":"F","evidence":{
              "title":"Report","locations":[{"path":"lib/a","line":13}],
              "packages":[{"name":"pkg","installed_version":"1.2"}],
              "details":{"rule":{"id":"check"},"weakness_ids":["CWE-22"],"remediation_instructions":"Update."}
            }}]}
            """;
        var finding = Assert.Single(ExternalFindings.Import(json).Findings);
        Assert.Equal("partner", finding.Provenance!.Source);
        Assert.Equal(13, finding.PrimaryLocation!.StartLine);
        Assert.Equal("check", finding.RuleId);
        Assert.Equal("Update.", finding.Remediation);
        Assert.Equal("CWE-22", Assert.Single(finding.Taxonomy!.Cwe));
        Assert.Equal("pkg", finding.Extensions!["evidence"].GetProperty("packages")[0].GetProperty("name").GetString());
    }

    [Fact]
    public void PreservesNativeEnvelopeExtensionsAndEmptyReports()
    {
        const string json = """
            {"documentType":"codex-security.findings","schemaVersion":"1.0","scanId":"s","findings":[],"custom":3}
            """;
        Assert.Equal(3, ExternalFindings.Import(json).AdditionalProperties!["custom"].GetInt32());
        Assert.Empty(ExternalFindings.Import("[]").Findings);
    }

    [Fact]
    public void ReadsSarifIndexesAndScores()
    {
        const string json = """
            {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scanner","rules":[
             {"id":"X","properties":{"security-severity":"9.1","tags":["external/cwe/cwe-022"]}}
            ]}},"artifacts":[{"location":{"uri":"a%20b.cs"}}],"results":[
             {"ruleIndex":0,"message":{"text":"test"},"locations":[{"physicalLocation":{"artifactLocation":{"index":0},"region":{"startLine":4}}}]}
            ]}]}
            """;
        var finding = Assert.Single(ExternalFindings.Import(json).Findings);
        Assert.Equal("X", finding.RuleId);
        Assert.Equal(SeverityLevel.Critical, finding.Severity.Level);
        Assert.Equal("a b.cs", finding.PrimaryLocation!.Path);
        Assert.Equal("CWE-22", Assert.Single(finding.Taxonomy!.Cwe));
    }

    [Fact]
    public void ExportsOrderedSarifWithGroupedRulesAndStableIds()
    {
        var first = Workspace.Sample;
        var second = first with { OccurrenceId = "A", Severity = new(SeverityLevel.Critical) };
        var text = ArtifactExporter.ExportArtifact(new FindingsDocument("test", [first, second]));
        var root = SecurityJson.Deserialize<JsonElement>(text);
        Assert.Equal("2.1.0", root.GetProperty("version").GetString());
        var run = root.GetProperty("runs")[0];
        var rule = Assert.Single(run.GetProperty("tool").GetProperty("driver").GetProperty("rules").EnumerateArray());
        Assert.Equal("9.5", rule.GetProperty("properties").GetProperty("security-severity").GetString());
        Assert.Contains("src/a%20b.cs", text);
        Assert.Contains("external/cwe/cwe-022", text);
        var read = ExternalFindings.Import(text);
        Assert.Equal(["A", "O1"], read.Findings.Select(f => f.OccurrenceId));
        Assert.Equal(SeverityLevel.High, read.Findings[1].Severity.Level);
    }

    [Fact]
    public void EscapesCsvAndRendersHumanFormats()
    {
        var finding = Workspace.Sample with { Title = "=quoted,\"value\"", Summary = "multi\nline" };
        var document = new FindingsDocument("id", [finding]);
        var csv = ArtifactExporter.ExportArtifact(document, ArtifactFormat.Csv);
        Assert.StartsWith("occurrence_id,finding_id,title,", csv);
        Assert.Contains("\"'=quoted,\"\"value\"\"\"", csv);
        Assert.Contains("\"multi\nline\"", csv);
        Assert.EndsWith("src/a b.cs,5,8\r\n", csv);
        Assert.Contains("High 1", ArtifactExporter.ExportArtifact(document, ArtifactFormat.Summary));
        Assert.Contains(finding.Remediation, ArtifactExporter.ExportArtifact(document, ArtifactFormat.Markdown));
    }

    [Fact]
    public async Task VerifiesManifestBindingAndPreservesMarkdown()
    {
        using var files = new Workspace();
        var text = SecurityJson.Serialize(Workspace.Document);
        files.Write("findings.json", text);
        var manifest = new ScanManifest(new("scan", "completed", new("git_revision", "id", "repo"), new(["."], []),
            new("producer", "1"), DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch,
            [new("findings.json", RecordHash.Sha256(text), "application/json")], ThreatModel: new("markdown", "# Original\n")));
        files.Write("scan-manifest.json", SecurityJson.Serialize(manifest));
        Assert.Equal("# Original\n", ArtifactExporter.ExportThreatModel(await ArtifactExporter.LoadAsync(files.Root)));
        files.Write("findings.json", text + "\n");
        await Assert.ThrowsAsync<ContractValidationException>(() => ArtifactExporter.LoadAsync(files.Root));
    }

    [Fact]
    public void ContractPreservesExtensionsAndWireEnums()
    {
        var finding = Workspace.Sample with
        {
            AdditionalProperties = new() { ["custom"] = JsonSerializer.SerializeToElement(33) },
            Validation = new("reviewed", Evidence: JsonSerializer.SerializeToElement(new[] { "yes" })),
        };
        var json = SecurityJson.Serialize(finding);
        Assert.Contains("\"level\": \"high\"", json);
        Assert.Equal(33, SecurityJson.Deserialize<Finding>(json).AdditionalProperties!["custom"].GetInt32());
        Assert.Equal("\"still_vulnerable\"", SecurityJson.Serialize(VerificationStatus.StillVulnerable));
        Assert.Throws<JsonException>(() => SecurityJson.Deserialize<ScanMode>("123"));
    }
}
