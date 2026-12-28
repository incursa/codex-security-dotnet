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

namespace Incursa.OpenAI.CodexSecurity.Cli;

internal sealed class Arguments
{
    private readonly Dictionary<string, List<string>> values = new(StringComparer.Ordinal);
    private readonly List<string> positionals = [];

    public Arguments(string[] args)
    {
        Command = args.FirstOrDefault() switch
        {
            null or "-h" or "--help" => "help",
            "-v" or "--version" => "version",
            "info" => "config",
            "classify-severity" => "classify",
            "suggest-owners" => "owners",
            "patch" => "remediate",
            var command => command,
        };
        var allowed = Command switch
        {
            "scan" or "config" => "config path exclude-path mode auth diff head working-tree base max-cost max-time output-dir fail-on-severity dry-run owner-suggestions",
            "import" => "format store repository",
            "export" => "format export-format export-artifact scan-dir",
            "classify" => "rubric scan-dir",
            "owners" => "source-root scan-dir",
            "components" => "exclude-path",
            "policy" => "fail-on-severity",
            "dedupe" => "scan-dir",
            "validate" or "remediate" => "repository",
            "cost" => "input output-tokens cached writes input-rate output-rate read-rate write-rate",
            "version" or "help" => string.Empty,
            _ => throw new ConfigurationException($"Unknown command {Command}."),
        };
        var literal = false;
        for (var i = 1; i < args.Length; i++)
        {
            var token = args[i];
            if (literal || !token.StartsWith('-') || token == "-")
            {
                positionals.Add(token);
                continue;
            }

            if (token == "--")
            {
                literal = true;
                continue;
            }

            var pair = token.Split('=', 2);
            var key = pair[0] switch
            {
                "-c" => "config",
                "-o" => "output",
                "-h" => "help",
                var flag when flag.StartsWith("--", StringComparison.Ordinal) => flag[2..],
                _ => throw new ConfigurationException($"Unknown flag {token}."),
            };
            if (key.Length == 0 || (key is not ("json" or "output" or "help") && !allowed.Split(' ').Contains(key)))
            {
                throw new ConfigurationException($"Unsupported flag --{key} for {Command}.");
            }

            var toggle = key is "json" or "working-tree" or "owner-suggestions" or "dry-run" or "help";
            if (toggle && pair.Length > 1)
            {
                throw new ConfigurationException($"--{key} does not take a value.");
            }

            var value = "true";
            if (!toggle)
            {
                if (pair.Length == 2)
                {
                    value = pair[1];
                }
                else if (++i < args.Length && !args[i].StartsWith("--", StringComparison.Ordinal))
                {
                    value = args[i];
                }
                else
                {
                    throw new ConfigurationException($"Missing --{key} value.");
                }

                ArgumentException.ThrowIfNullOrWhiteSpace(value);
            }

            if (!values.TryGetValue(key, out var entries))
            {
                entries = [];
                values[key] = entries;
            }
            else if (key is not ("path" or "exclude-path"))
            {
                throw new ConfigurationException($"Repeated --{key}.");
            }

            entries.Add(value);
        }

        if (Has("help"))
        {
            Command = "help";
        }

        var max = Command switch
        {
            "policy" => Position(0) == "diff" ? 3 : 2,
            "version" or "cost" => 0,
            _ => Has("scan-dir") ? 0 : 1,
        };
        if (positionals.Count > max)
        {
            throw new ConfigurationException("Too many arguments.");
        }
    }

    public string Command { get; }
    public string? this[string key] => values.GetValueOrDefault(key)?.FirstOrDefault();
    public bool Has(string key) => values.ContainsKey(key);
    public string? Position(int index) => positionals.ElementAtOrDefault(index);
    public string File(int index = 0) => this["scan-dir"] ?? Position(index) ?? throw new ConfigurationException("Expected a file or scan directory.");
    public string Require(string name) => this[name] ?? throw new ConfigurationException($"Expected --{name}.");

    public T Choice<T>(string key, T fallback)
        where T : struct, Enum
    {
        if (this[key] is not { } text)
        {
            return fallback;
        }

        if (typeof(T) == typeof(ArtifactFormat) && text == "md")
        {
            text = "markdown";
        }

        if (typeof(T) == typeof(ScanAuthMode) && text == "api-key")
        {
            text = "apikey";
        }

        if (typeof(T) == typeof(ImportFormat) && text == "json")
        {
            text = "native";
        }

        return Enum.GetNames<T>().Contains(text, StringComparer.OrdinalIgnoreCase) ? Enum.Parse<T>(text, true) : throw new ConfigurationException($"Unknown --{key} value {text}.");
    }

    public decimal Rate(string name, decimal? fallback = null) =>
        !Has(name) && fallback != null ? fallback.Value : decimal.Parse(Require(name), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture);

    public long Tokens(string name, long? fallback = null) =>
        !Has(name) && fallback != null ? fallback.Value : long.Parse(Require(name), NumberStyles.None, CultureInfo.InvariantCulture);

    public List<string>? Paths(string name) => values.GetValueOrDefault(name);

    public ScanOptions Scan()
    {
        var repository = Position(0) ?? Environment.CurrentDirectory;
        var project = this["config"] ?? Environment.GetEnvironmentVariable("CODEX_SECURITY_PROJECT_CONFIG");
        if ((Has("head") && !Has("diff")) || (Has("base") && !Has("working-tree")))
        {
            throw new ConfigurationException("Use --head with --diff and --base with --working-tree.");
        }

        var scope = new ProjectScope(Paths("path"),
            Has("diff") ? new(Require("diff"), this["head"] ?? "HEAD") : null,
            Has("working-tree") ? new(this["base"] ?? "HEAD") : null);
        var scan = new ProjectScan(
            Mode: Has("mode") ? Choice("mode", ScanMode.Standard) : null,
            Scope: scope == new ProjectScope() ? null : scope,
            ExcludePaths: Paths("exclude-path"),
            MaxTimeMinutes: Has("max-time") ? Rate("max-time") : null,
            OwnerSuggestions: Has("owner-suggestions") ? true : null);
        var settings = new ProjectConfig(
            Auth: Has("auth") ? Choice("auth", ScanAuthMode.Auto) : null,
            Scan: scan,
            Limits: Has("max-cost") ? new(Rate("max-cost")) : null,
            Policy: Has("fail-on-severity") ? new(Choice("fail-on-severity", SeverityLevel.High)) : null,
            Output: Has("output-dir") ? new(Path.GetFullPath(Require("output-dir"))) : null);
        return new(repository, project == null ? null : Path.GetFullPath(project), settings);
    }
}
