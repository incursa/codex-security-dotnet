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

using System.Text;
using System.Text.Json;
using Incursa.OpenAI.CodexSecurity.Cli;

namespace Incursa.OpenAI.CodexSecurity.Tests;

public sealed class ReportImportTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ImportsMarkedUnicodeAndRejectsTruncation(bool bigEndian)
    {
        using var files = new Workspace();
        var path = files.Write("scanner.json");
        var encoding = new UnicodeEncoding(bigEndian, true, true);
        var report = """{"vulnerabilities":[{"id":"V1","name":"lib","title":"λ"}]}""";
        await File.WriteAllTextAsync(path, report, encoding);
        var output = Path.Combine(files.Root, "result.json");
        var cli = new CommandLine(new());
        Assert.Equal(0, await cli.RunAsync(["import", path, "--output", output], TextWriter.Null, TextWriter.Null));
        var imported = await ExternalFindings.ImportFileAsync(output);
        Assert.Equal("λ", Assert.Single(imported.Findings).Title);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(output));
        }

        var bytes = await File.ReadAllBytesAsync(path);
        await File.WriteAllBytesAsync(path, bytes[..^1]);
        await Assert.ThrowsAsync<ContractValidationException>(() => ExternalFindings.ImportFileAsync(path, ImportFormat.Snyk));
        Assert.Equal(2, await cli.RunAsync(["export", path], TextWriter.Null, TextWriter.Null));
        await File.WriteAllBytesAsync(path, [0x5b, 0x22, 0xff, 0x22, 0x5d]);
        await Assert.ThrowsAsync<ContractValidationException>(() => ExternalFindings.ImportFileAsync(path));
    }

    [Fact]
    public async Task CreatesPrivateStoreRecords()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var files = new Workspace();
        var store = new LocalFindingsStore(files.Root);
        Assert.Equal(1, await store.InsertAsync("repo", Workspace.Document));
        var folder = Assert.Single(Directory.GetDirectories(files.Root));
        const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        Assert.Equal(owner | UnixFileMode.UserExecute, File.GetUnixFileMode(folder));
        Assert.Equal(owner, File.GetUnixFileMode(Assert.Single(Directory.GetFiles(folder))));
    }

    [Fact]
    public void RetainsOrderedSnykAdvisoriesAcrossJsonRoundTrip()
    {
        var report = """
            {"vulnerabilities":[{"id":"V1","name":"lib","title":"Check",
              "identifiers":{"CVE":["CVE-1","V1"],"GHSA":["GHSA-1",null,"","GHSA-1","GHSA-2"],"CWE":["CWE-22"]}}]}
            """;
        var imported = ExternalFindings.Import(report);
        var item = Assert.Single(ExternalFindings.Import(SecurityJson.Serialize(imported)).Findings);
        var ids = item.Extensions!["import"].GetProperty("advisoryIds").EnumerateArray();
        Assert.Equal(["V1", "CVE-1", "GHSA-1", "GHSA-2"], ids.Select(id => id.GetString()));
        Assert.Equal("CWE-22", Assert.Single(item.Taxonomy!.Cwe));
    }

    [Theory]
    [InlineData("https://github.com:443/Owner/Project/tree/feature%2Fone/?ref=1#top", "https://github.com:443/Owner/Project")]
    [InlineData("https://github.com/Owner/Project", "https://github.com/Owner/Project")]
    [InlineData("https://gitlab.com/Group/Sub/Project", "https://gitlab.com/Group/Sub/Project")]
    public void PreservesWizRepositoryForNativeAndExternalReports(string url, string expected)
    {
        var asset = new { id = "a", type = "REPOSITORY_BRANCH", cloudProviderURL = url };
        var native = new { id = "f", name = "V1", detailedName = "lib", vulnerableAsset = asset };
        var evidence = new { title = "Check", source_data = new { vulnerableAsset = asset } };
        var external = new { source = new { provider = "wiz" }, items = new[] { new { source_finding_id = "f", evidence } } };
        foreach (var json in new[] { SecurityJson.Serialize(native), SecurityJson.Serialize(external) })
        {
            var item = Assert.Single(ExternalFindings.Import(json).Findings);
            Assert.Equal(expected, item.Extensions!["import"].GetProperty("repositoryUrl").GetString());
        }
    }

    [Fact]
    public void RechecksWizRepositoryClaimsInRetainedRows()
    {
        const string repository = "https://host.example:443/org/project";
        static string Report(string url, object? asset = null)
        {
            var row = new { CloudPlatform = "GitHub", CloudProviderURL = url };
            var source = new { format = "wiz-code-vulnerability-csv", row, vulnerableAsset = asset };
            return JsonSerializer.Serialize(new { source_finding_id = "1", evidence = new { title = "Check", source_data = source } });
        }

        var report = Report(repository + "/tree/release%2Fone");
        var item = Assert.Single(ExternalFindings.Import(report, ImportFormat.Wiz).Findings);
        Assert.Equal(repository, item.Extensions!["import"].GetProperty("repositoryUrl").GetString());
        Assert.Throws<ContractValidationException>(() => ExternalFindings.Import(Report(repository), ImportFormat.Wiz));
        var asset = new { type = "REPOSITORY_BRANCH", cloudProviderURL = repository };
        Assert.Throws<ContractValidationException>(() => ExternalFindings.Import(Report(repository + "/tree/main", asset), ImportFormat.Wiz));
    }

    [Theory]
    [InlineData("https://@github.com/org/project")]
    [InlineData("https://github.com/org/%2e%2e/tree/main")]
    [InlineData("https://github.com/org/project%2Fother")]
    [InlineData("https://github.com/org/project/tree/feature%2F..%2Fother")]
    [InlineData("https://github.com/org/project/tree/%zz")]
    [InlineData("https://github.com/org/project/tree/%ff")]
    [InlineData("https://github.com/org/project/tree/main//src")]
    [InlineData("https://github.com/org/project/tree/%5C")]
    [InlineData("invalid")]
    public void RejectsAmbiguousRepositoryClaims(string url)
    {
        var asset = new { id = "a", nativeType = "github#repositoryBranch", cloudProviderURL = url };
        var report = new { id = "f", name = "V1", detailedName = "lib", vulnerableAsset = asset };
        Assert.Throws<ContractValidationException>(() => ExternalFindings.Import(SecurityJson.Serialize(report)));
    }

    [Theory]
    [InlineData("Available locally", true)]
    [InlineData(" Repeat once ", false)]
    [InlineData(null, false)]
    public void MarkdownShowsEachAttackSummaryOnce(string? summary, bool distinct)
    {
        var attack = new { summary = "Repeat once", reachability = new { summary } };
        var finding = Workspace.Sample with { AttackPath = JsonSerializer.SerializeToElement(attack) };
        var markdown = ArtifactExporter.ExportArtifact(new FindingsDocument("scan", [finding]), ArtifactFormat.Markdown);
        Assert.Equal(2, markdown.Split("Repeat once").Length);
        Assert.Contains("**Reachability**", markdown);
        Assert.Equal(distinct, markdown.Contains("**Reproduction summary**", StringComparison.Ordinal));
        if (distinct)
        {
            Assert.Contains(summary!, markdown);
        }
    }
}
