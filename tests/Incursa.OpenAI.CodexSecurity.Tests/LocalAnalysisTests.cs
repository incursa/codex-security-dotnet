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

public sealed class LocalAnalysisTests
{
    [Theory]
    [InlineData(0, SeverityLevel.Informational)]
    [InlineData(1, SeverityLevel.Low)]
    [InlineData(4, SeverityLevel.Medium)]
    [InlineData(7, SeverityLevel.High)]
    [InlineData(9, SeverityLevel.Critical)]
    public void ClassifiesBoundaryScores(int score, SeverityLevel expected)
    {
        var finding = Workspace.Sample with { Severity = new(SeverityLevel.Low, score) };
        var result = new SeverityRubric().ClassifySeverity(finding);
        Assert.Equal(expected, result.Level);
        Assert.Equal("rubric", result.Source);
        Assert.Equal(64, result.InputSha256.Length);
    }

    [Fact]
    public void RuleOverridesWinAndUnscoredFindingsKeepSeverity()
    {
        var item = Workspace.Sample;
        var rubric = new SeverityRubric(Rules: new Dictionary<string, SeverityLevel> { [item.RuleId] = SeverityLevel.Low });
        Assert.Equal(SeverityLevel.Low, rubric.ClassifySeverity(item).Level);
        Assert.Equal("existing-severity", new SeverityRubric().ClassifySeverity(item).Source);
        Assert.Throws<ConfigurationException>(() => new SeverityRubric(High: 3).ClassifySeverity(item));
        Assert.Throws<ContractValidationException>(() => new SeverityRubricSnapshot("A", 1, "bad").Validate());
    }

    [Fact]
    public void EstimatesWithCacheReadsWritesAndUnknownWriteBound()
    {
        var usage = new ScanTokenUsage(1000, 200, 300, 100, false);
        var prices = new ScanPricingContext(new(1, 0.5m, 2, 5), new(2, 1, 4, 10));
        var cost = CostEstimator.EstimateScanCost(usage, prices)!;
        Assert.Equal(0.00195m, cost.EstimatedUsd);
        Assert.Equal(0.0051m, cost.EstimatedUsdRange!.Max);
        Assert.Null(CostEstimator.EstimateScanCost(usage, null));
        Assert.Null(CostEstimator.EstimateScanCost(usage, new(prices.UsdPerMillionTokens))!.EstimatedUsdRange!.Max);
        Assert.Throws<ContractValidationException>(() => CostEstimator.EstimateScanCost(usage with { InputTokens = 399 }, prices));
        Assert.Throws<ConfigurationException>(() => CostEstimator.EstimateScanCost(usage, new(new(-1, 1, 2, 3))));
    }

    [Fact]
    public void ThresholdIsInclusiveAndReportOnlyByDefault()
    {
        Assert.True(new SecurityPolicy().Evaluate([Workspace.Sample]).Passed);
        Assert.True(new SecurityPolicy(SeverityLevel.Critical).Evaluate([Workspace.Sample]).Passed);
        var decision = new SecurityPolicy(SeverityLevel.High).Evaluate([Workspace.Sample]);
        Assert.False(decision.Passed);
        Assert.Equal("O1", Assert.Single(decision.Violations));
    }

    [Fact]
    public void DiffsRepeatedLinesNewFilesAndMissingFinalNewline()
    {
        Assert.Empty(SecurityPolicy.Diff("a", "a"));
        Assert.Equal("--- /dev/null\n+++ b/SECURITY.md\n@@ -0,0 +1 @@\n+one\n", SecurityPolicy.Diff(null, "one\n"));
        Assert.Equal("--- a/file\n+++ b/file\n@@ -1,3 +1,3 @@\n a\n-b\n+c\n a\n\\ No newline at end of file\n",
            SecurityPolicy.Diff("a\nb\na", "a\nc\na", "file"));
        var before = string.Join('\n', Enumerable.Range(0, 20));
        var after = before.Replace("2\n", "x\n", StringComparison.Ordinal);
        Assert.Equal(2, SecurityPolicy.Diff(before, after).Split("@@ -").Length - 1);
    }

    [Theory]
    [InlineData("other/file", "all")]
    [InlineData("src/a.cs", "org/team")]
    [InlineData("src/deep/a.cs", "all")]
    [InlineData("src/deep/test.cs", "tester")]
    [InlineData("lib/test.cs", "tester")]
    [InlineData("docs/a b", "docs")]
    [InlineData("src/private/a.cs", null)]
    public void MatchesOwnerPatternsAndOwnerlessRules(string path, string? expected)
    {
        var rules = new CodeOwners("""
            * @all
            /src/* @org/team
            **/tes?.cs @tester
            /src/private/
            docs/a\ b @docs # details
            * invalid-handle
            !src @ignore
            """);
        Assert.Equal(expected, rules.Match(path)?.Owners.FirstOrDefault()?.Handle);
    }

    [Fact]
    public void UsesPreferredOwnersFileAndAbstainsWhenUnmatched()
    {
        using var files = new Workspace();
        files.Write("CODEOWNERS", "* @other");
        files.Write(".github/CODEOWNERS", "src/ dev@example.test");
        var suggestions = CodeOwners.Load(files.Root).SuggestOwners([Workspace.Sample, Workspace.Sample with { Locations = [] }]);
        Assert.Equal("dev@example.test", suggestions[0].Owner?.Email);
        Assert.Equal("abstained", suggestions[1].Status);
    }

    [Fact]
    public void PlansSortedComponentsHonoringNestedExclusionsAndRejectingOverlaps()
    {
        using var files = new Workspace();
        var file = files.Write("src/a.cs");
        files.Write("src/gen/b.cs");
        files.Write("README");
        files.Write(".git/index");
        var plan = ComponentPlanner.PlanComponents(files.Root, ["src/gen"]);
        Assert.Equal([".", "src"], plan.Components.Select(c => c.Name));
        Assert.Equal("src/a.cs", Assert.Single(plan.Components[1].Paths));
        var normalized = ComponentPlanner.NormalizeComponentPlan(files.Root, new([new(" api ", [file, "./src/a.cs"])]));
        Assert.Equal("api", normalized.Components[0].Name);
        Assert.Single(normalized.Components[0].Paths);
        Assert.Throws<InvalidTargetException>(() => ComponentPlanner.NormalizeComponentPlan(files.Root,
            new([new("first", ["src"]), new("second", ["src/a.cs"])])));
    }

    [Fact]
    public void HashIsIndependentOfObjectKeyOrderButSensitiveToArrays()
    {
        var a = SecurityJson.Deserialize<JsonElement>("""{"b":[1,2],"a":{"z":0,"y":"ok"}}""");
        var b = SecurityJson.Deserialize<JsonElement>("""{"a":{"y":"ok","z":0},"b":[1,2]}""");
        Assert.Equal(RecordHash.Compute(a), RecordHash.Compute(b));
        Assert.NotEqual(RecordHash.Compute(new[] { 1, 2 }), RecordHash.Compute(new[] { 2, 1 }));
    }

    [Fact]
    public async Task StoreIsIdempotentAcrossInstancesAndDetectsChanges()
    {
        using var files = new Workspace();
        var store = new LocalFindingsStore(files.Root);
        var inserts = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ =>
            new LocalFindingsStore(files.Root).InsertAsync("repo", Workspace.Document)));
        Assert.Equal(1, inserts.Sum());
        var record = Assert.Single(await new LocalFindingsStore(files.Root).ListAsync("repo"));
        Assert.Equal(RecordHash.Compute(Workspace.Sample), record.Sha256);
        Assert.Empty(await store.ListAsync("other"));
        Assert.Empty(await store.ListAsync("repo", 1));
        var path = Directory.GetFiles(files.Root, "*.json", SearchOption.AllDirectories).Single();
        files.Write(path, SecurityJson.Serialize(record with { Sha256 = "wrong" }));
        await Assert.ThrowsAsync<ContractValidationException>(() => store.InsertAsync("repo", Workspace.Document));
        await Assert.ThrowsAsync<ContractValidationException>(() => store.ListAsync("repo"));
    }

    [Fact]
    public async Task DedupeKeepsHighestSeverityAndEmbeddingsOnlySuggestMatches()
    {
        var finding = Workspace.Sample with { Fingerprints = new("match") };
        var other = finding with { OccurrenceId = "other", Severity = new(SeverityLevel.Critical) };
        var foreign = finding with { Provenance = new("foreign"), OccurrenceId = "foreign" };
        var groups = Deduplication.DeduplicateRecords([finding, foreign, other]);
        Assert.Equal(2, groups.Count);
        Assert.Equal(other, groups[0].Representative);
        Assert.Equal(finding, Assert.Single(groups[0].Duplicates));
        var client = new CodexSecurityClient(new() { FindingEmbedder = new Embedder() });
        Assert.Equal(other, Assert.Single(await client.FindPotentialDuplicatesAsync(finding, [other, foreign])));
    }

    private sealed class Embedder : IFindingEmbedder
    {
        public Task<ReadOnlyMemory<float>> EmbedAsync(Finding finding, CancellationToken cancellationToken) =>
            Task.FromResult<ReadOnlyMemory<float>>(finding.OccurrenceId == "foreign" ? new float[] { 0, 1 } : new float[] { 1, 0 });
    }
}
