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
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.CodexSecurity;

public sealed record OwnerIdentity(string Kind, string? Provider = null, string? Handle = null, string? Email = null);

public sealed record OwnerEvidence(string Path, string Pattern, int Line, IReadOnlyList<OwnerIdentity> Owners);

public sealed record OwnerSuggestion(string FindingId, string OccurrenceId, string Status, OwnerIdentity? Owner,
    string Reason, IReadOnlyList<OwnerEvidence> Evidence);

public sealed class CodeOwners
{
    private readonly List<Rule> rules = [];

    public CodeOwners(string source)
    {
        var number = 0;
        using var reader = new StringReader(source);
        while (reader.ReadLine() is { } line)
        {
            number++;
            var value = line.TrimStart();
            var pattern = Regex.Match(value, @"^(?:\\.|[^\s\\])+").Value;
            if (pattern.Length == 0 || pattern[0] is '#' or '!' || pattern.StartsWith(@"\#", StringComparison.Ordinal)
                || pattern.Contains("***", StringComparison.Ordinal) || pattern.IndexOfAny(['[', ']']) >= 0)
            {
                continue;
            }

            var tokens = value[pattern.Length..].Split('#')[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            var owners = new List<OwnerIdentity>();
            foreach (var token in tokens)
            {
                if (Regex.IsMatch(token, @"^@[a-zA-Z0-9](?:[a-zA-Z0-9_-]*[a-zA-Z0-9])?(?:/[a-zA-Z0-9_.-]+)?$"))
                {
                    owners.Add(new(token.Contains('/') ? "group" : "person", "github", token[1..]));
                }
                else if (Regex.IsMatch(token, @"^[^@\s]+@[^@\s]+$"))
                {
                    owners.Add(new("person", Email: token));
                }
            }

            if (owners.Count == tokens.Length)
            {
                rules.Add(new(pattern, number, owners, Compile(pattern)));
            }
        }
    }

    public static CodeOwners Load(string repository)
    {
        foreach (var name in new[] { ".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS" })
        {
            if (File.Exists(Path.Combine(repository, name)))
            {
                return new(File.ReadAllText(RepositoryPaths.Existing(repository, name)));
            }
        }

        return new(string.Empty);
    }

    public OwnerEvidence? Match(string path)
    {
        var normalized = RepositoryPaths.Normalize(path, false);
        var rule = rules.LastOrDefault(r => r.Matcher.IsMatch(normalized));
        return rule == null ? null : new(normalized, rule.Pattern, rule.Line, rule.Owners);
    }

    public IReadOnlyList<OwnerSuggestion> SuggestOwners(IEnumerable<Finding> findings) =>
        findings.Select(f =>
        {
            var evidence = f.Locations.Select(l => l.Path).Distinct().Select(Match).OfType<OwnerEvidence>().ToArray();
            var candidates = evidence.SelectMany(e => e.Owners).GroupBy(o => o).OrderByDescending(g => g.Count()).ToArray();
            var owner = candidates.Length == 0 ? null : candidates[0].Key;
            return new OwnerSuggestion(f.FindingId, f.OccurrenceId, owner == null ? "abstained" : "identified", owner,
                owner == null ? "No owner matched." : "Most matched locations, with ties resolved in file and owner order.", evidence);
        }).ToArray();

    private static Regex Compile(string raw)
    {
        var directory = raw.EndsWith('/');
        var pattern = raw.Trim('/');
        var rooted = raw.StartsWith('/') || pattern.Contains('/');
        var expression = new StringBuilder(rooted ? "^" : "(?:^|/)");
        for (var i = 0; i < pattern.Length; i++)
        {
            if (pattern[i] == '\\' && i + 1 < pattern.Length)
            {
                expression.Append(Regex.Escape(pattern[++i].ToString()));
            }
            else if ((i == 0 || pattern[i - 1] == '/') && pattern.AsSpan(i).StartsWith("**/", StringComparison.Ordinal))
            {
                expression.Append("(?:.*/)?");
                i += 2;
            }
            else if ((i == 0 || pattern[i - 1] == '/') && pattern.AsSpan(i).SequenceEqual("**"))
            {
                expression.Append(".*");
                i++;
            }
            else
            {
                expression.Append(pattern[i] switch
                {
                    '?' => "[^/]",
                    '*' => "[^/]*",
                    _ => Regex.Escape(pattern[i].ToString()),
                });
            }
        }

        var immediate = pattern.Split('/')[^1] is "*" or "?";
        expression.Append(directory ? "/" : immediate ? "$" : "(?:/|$)");
        return new(expression.ToString(), RegexOptions.NonBacktracking);
    }

    private sealed record Rule(string Pattern, int Line, IReadOnlyList<OwnerIdentity> Owners, Regex Matcher);
}
