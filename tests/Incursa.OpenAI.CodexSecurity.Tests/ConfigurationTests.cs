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

using System.Text.Json.Nodes;

namespace Incursa.OpenAI.CodexSecurity.Tests;

public sealed class ConfigurationTests
{
    [Theory]
    [InlineData(@"\\?\C:\repo\src", @"C:\repo\src")]
    [InlineData(@"\\.\UNC\share\repo", @"\\share\repo")]
    [InlineData("//?/unc/host/share/dir", @"\\host\share\dir")]
    [InlineData(@"\\?\Volume{test}\repo", @"\\?\Volume{test}\repo")]
    [InlineData(@"\\server\share", @"\\server\share")]
    public void ComparesWindowsDriveAndShareAliases(string path, string expected) =>
        Assert.Equal(expected, RepositoryPaths.OrdinaryWindowsPath(path));

    [Theory]
    [InlineData("aux.txt", true)]
    [InlineData("COM¹", true)]
    [InlineData("Lpt9", true)]
    [InlineData("CONIN$", true)]
    [InlineData("docs.", true)]
    [InlineData("data ", true)]
    [InlineData("a:b", true)]
    [InlineData("COM10", false)]
    [InlineData("console", false)]
    [InlineData(".", false)]
    public void ClassifiesAmbiguousWindowsComponents(string name, bool expected) =>
        Assert.Equal(expected, RepositoryPaths.IsUnsafeWindowsName(name));

    [Fact]
    public async Task PreservesLongPathsDuringDiscoveryAndPlanning()
    {
        using var files = new Workspace();
        var directory = string.Join('/', Enumerable.Repeat(new string('a', 60), 5));
        var config = files.Write(directory + "/codex-security.json", "{}");
        var root = Path.GetDirectoryName(config)!;
        var resolved = await new CodexSecurityClient().PreflightAsync(new(root));
        Assert.Equal(config, resolved.ProjectConfig.Path);
        var component = Assert.Single(ComponentPlanner.PlanComponents(root).Components);
        Assert.Equal("codex-security.json", Assert.Single(component.Paths));
        if (OperatingSystem.IsWindows() && Path.GetPathRoot(root)?.Length == 3)
        {
            var alias = @"\\?\" + root;
            Assert.Throws<InvalidTargetException>(() => RepositoryPaths.CheckOutput(root, Path.Combine(alias, "reports")));
            Assert.Throws<InvalidTargetException>(() => RepositoryPaths.CheckOutput(alias, Path.Combine(root, "reports")));
        }
    }

    [Fact]
    public async Task RejectsLossyAndMultilinePaths()
    {
        using var files = new Workspace();
        var invalid = Path.Combine(files.Root, "bad\ud800.json");
        await Assert.ThrowsAsync<InvalidTargetException>(() => ProjectConfiguration.LoadProjectConfigAsync(invalid));
        Assert.Throws<InvalidTargetException>(() => new LocalFindingsStore(invalid));
        foreach (var suffix in new[] { "a\nb", "a\u2028b", "a\u2029b", "a\udfff" })
        {
            var settings = new ProjectConfig(Output: new(files.Root + suffix));
            await Assert.ThrowsAsync<InvalidTargetException>(() =>
                new CodexSecurityClient().PreflightAsync(new(files.Root, Overrides: settings)));
        }
    }

    [Fact]
    public async Task UsesNearestVisibleFileAndExplicitOverrides()
    {
        using var files = new Workspace();
        var child = Directory.CreateDirectory(Path.Combine(files.Root, "src")).FullName;
        var parent = files.Write("codex-security.json", """{"auth":"api-key"}""");
        files.Write("src/.codex-security.json", """{"auth":"chatgpt"}""");
        Assert.Equal(ScanAuthMode.Chatgpt, (await ProjectConfiguration.LoadProjectConfigAsync(directory: child)).Options.Auth);
        var visible = files.Write("src/codex-security.json", """
            {
              "auth":"auto",
              "scan":{"mode":"deep","scope":{"paths":["./src","src"]},"knowledge_base":["a.md"],"deep":{"workers":2}},
              "limits":{"max_cost_usd_per_scan":4.5},
              "policy":{"fail_on_severity":"high"},
              "output":{"directory":"../reports"}
            }
            """);
        var config = await ProjectConfiguration.LoadProjectConfigAsync(directory: child, overrides: new(Limits: new(3)));
        Assert.Equal(visible, config.ProjectConfig.Path);
        Assert.Equal("cli", config.ProjectConfig.Sources["limits.max_cost_usd_per_scan"]);
        Assert.Equal("project", config.ProjectConfig.Sources["scan.mode"]);
        Assert.Equal("default", config.ProjectConfig.Sources["scan.instructions_file"]);
        Assert.Equal(3, config.Options.MaxCostUsd);
        Assert.Equal(SeverityLevel.High, config.Options.FailureSeverity);
        Assert.Equal(2, config.Options.Deep!.Workers);
        Assert.Equal(3, config.Options.Deep.SubagentsPerWorker);
        Assert.Equal(5760, config.Options.MaxTimeMinutes);
        Assert.Equal("src", Assert.Single(config.Options.Target.Paths!));
        Assert.Equal(Path.Combine(child, "a.md"), Assert.Single(config.Options.KnowledgeBasePaths));
        Assert.Equal(Path.Combine(files.Root, "reports"), config.Options.OutputDir);
        Assert.Equal(ScanAuthMode.ApiKey, (await ProjectConfiguration.LoadProjectConfigAsync(parent, child)).Options.Auth);
    }

    [Fact]
    public async Task DiscoveryStopsAtRepositoryBoundary()
    {
        using var files = new Workspace();
        files.Write("codex-security.json", "broken");
        files.Write("repo/.git");
        var defaults = await ProjectConfiguration.LoadProjectConfigAsync(directory: Path.Combine(files.Root, "repo"));
        Assert.Null(defaults.ProjectConfig.Path);
        Assert.Equal(ScanMode.Standard, defaults.Options.Mode);
        Assert.Equal(".", Assert.Single(defaults.Options.Target.Paths!));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("""{"scan":null}""")]
    [InlineData("""{"scan":{"validation":{"tenzai":{"application_id":"app"}}}}""")]
    [InlineData("""{"scan":{"validation":{"continuum":{"environment_id":"env","wait_minutes":241}}}}""")]
    [InlineData("""{"validation":{"analyzers":{}}}""")]
    [InlineData("""{"scan":{"mode":"deep","max_time_minutes":30,"deep":{"max_time_hours":1}}}""")]
    [InlineData("{")]
    [InlineData("""{"unknown":0}""")]
    [InlineData("""{"validation":{},"exploitability":{}}""")]
    [InlineData("""{"auth":"auto","auth":"api-key"}""")]
    [InlineData("""{"scan":{"mode":"fast"}}""")]
    [InlineData("""{"scan":{"scope":{"paths":[]}}}""")]
    [InlineData("""{"scan":{"deep":{"workers":0}}}""")]
    [InlineData("""{"scan":{"scope":{"paths":["../secret"]}}}""")]
    [InlineData("""{"scan":{"mode":"deep","scope":{"diff":{"base":"main"}}}}""")]
    [InlineData("""{"scan":{"scope":{"paths":["src"],"working_tree":{}}}}""")]
    [InlineData("""{"policy":{"fail_on_severity":"informational"}}""")]
    [InlineData("""{"limits":{"max_cost_usd_per_scan":0}}""")]
    public async Task RejectsMalformedConfigurations(string content)
    {
        using var files = new Workspace();
        var path = files.Write("cfg.json", content);
        await Assert.ThrowsAnyAsync<ConfigurationException>(() => ProjectConfiguration.LoadProjectConfigAsync(path));
    }

    [Fact]
    public void MergesNestedSettingsAndRetainsBothPathBases()
    {
        using var files = new Workspace();
        var original = JsonNode.Parse("""{"tools":{"one":1,"two":2}}""")!.AsObject();
        var config = ProjectConfiguration.ResolveProjectConfig(
            new(Scan: new(Scope: new(Diff: new("main")), InstructionsFile: "a.md"), Codex: original),
            files.Root,
            new(Scan: new(ValidationFile: "b.md"), Codex: JsonNode.Parse("""{"tools":{"two":3}}""")!.AsObject()),
            "more/config.json");
        Assert.Equal("HEAD", config.Options.Target.Diff!.Head);
        Assert.Equal(Path.Combine(files.Root, "more", "a.md"), config.Options.ScanPromptFile);
        Assert.Equal(Path.Combine(files.Root, "b.md"), config.Options.ValidationPromptFile);
        Assert.Equal(2, original["tools"]!["two"]!.GetValue<int>());
        Assert.Equal(3, config.CodexOverrides["tools"]!["two"]!.GetValue<int>());
        Assert.Equal("project", config.ProjectConfig.Sources["codex.tools.one"]);
        Assert.Equal("cli", config.ProjectConfig.Sources["codex.tools.two"]);
    }

    [Fact]
    public void DeepOverridesMergeIndividualFields()
    {
        var config = ProjectConfiguration.ResolveProjectConfig(
            new(Scan: new(Mode: ScanMode.Deep, Deep: new(Workers: 2, MaxTimeHours: 3))),
            overrides: new(Scan: new(Deep: new(MaxDiscoveryRuns: 8), MaxTimeMinutes: 30)));
        Assert.Equal(2, config.Options.Deep!.Workers);
        Assert.Equal(8, config.Options.Deep.MaxDiscoveryRuns);
        Assert.Equal(0.5m, config.Options.Deep.MaxTimeHours);
        Assert.Equal("project", config.ProjectConfig.Sources["scan.deep.workers"]);
        Assert.Equal("cli", config.ProjectConfig.Sources["scan.deep.max_discovery_runs"]);
    }

    [Fact]
    public async Task ProtectsRepositoryOutput()
    {
        using var files = new Workspace();
        await Assert.ThrowsAsync<InvalidTargetException>(() => new CodexSecurityClient().PreflightAsync(
            new(files.Root, Overrides: new(Output: new("inside")))));
    }
}
