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

namespace Incursa.OpenAI.CodexSecurity;

public sealed record PolicyResult(bool Passed, IReadOnlyList<string> Violations);

public sealed record SecurityPolicy(SeverityLevel? FailOnSeverity = null)
{
    public PolicyResult Evaluate(IEnumerable<Finding> findings)
    {
        var violations = findings.Where(f => f.Severity.Level >= FailOnSeverity).Select(f => f.OccurrenceId).ToArray();
        return new(violations.Length == 0, violations);
    }

    public static string Diff(string? before, string after, string path = "SECURITY.md")
    {
        var oldLines = Lines(before ?? string.Empty);
        var newLines = Lines(after);
        var changes = Changes(oldLines, newLines);
        if (changes.Count == 0)
        {
            return string.Empty;
        }

        var output = new StringBuilder("--- ").Append(before == null ? "/dev/null" : "a/" + path).Append("\n+++ b/").Append(path).Append('\n');
        void Emit(string[] lines, int start, int stop, char prefix)
        {
            for (var i = start; i < stop; i++)
            {
                output.Append(prefix).Append(lines[i]);
                if (!lines[i].EndsWith('\n'))
                {
                    output.Append("\n\\ No newline at end of file\n");
                }
            }
        }

        for (var next = 0; next < changes.Count;)
        {
            var first = changes[next];
            var end = next + 1;
            while (end < changes.Count && changes[end].A - changes[end - 1].OldEnd <= 6)
            {
                end++;
            }

            var last = changes[end - 1];
            var line = Math.Max(0, first.A - 3);
            var stop = Math.Min(oldLines.Length, last.OldEnd + 3);
            output.Append("@@ -").Append(Range(line, stop)).Append(" +")
                .Append(Range(Math.Max(0, first.B - 3), Math.Min(newLines.Length, last.NewEnd + 3))).Append(" @@\n");
            while (next < end)
            {
                var change = changes[next++];
                Emit(oldLines, line, change.A, ' ');
                Emit(oldLines, change.A, change.OldEnd, '-');
                Emit(newLines, change.B, change.NewEnd, '+');
                line = change.OldEnd;
            }

            Emit(oldLines, line, stop, ' ');
        }

        return output.ToString();
    }

    private static string Range(int start, int end) => (end - start) switch
    {
        0 => $"{start},0",
        1 => $"{start + 1}",
        _ => $"{start + 1},{end - start}",
    };

    private static string[] Lines(string text)
    {
        var lines = new List<string>();
        for (var start = 0; start < text.Length;)
        {
            var newline = text.IndexOf('\n', start);
            var end = newline == -1 ? text.Length : newline + 1;
            lines.Add(text[start..end]);
            start = end;
        }

        return lines.ToArray();
    }

    // Pair equal lines by occurrence, retaining the longest ordered chain of matches.
    private static List<Change> Changes(string[] a, string[] b)
    {
        var start = 0;
        var x = a.Length;
        var y = b.Length;
        while (start < Math.Min(x, y) && a[start] == b[start])
        {
            start++;
        }

        while (x > start && y > start && a[x - 1] == b[y - 1])
        {
            x--;
            y--;
        }

        var positions = new Dictionary<string, Queue<int>>(StringComparer.Ordinal);
        for (var j = start; j < y; j++)
        {
            if (!positions.TryGetValue(b[j], out var queue))
            {
                queue = new();
                positions.Add(b[j], queue);
            }

            queue.Enqueue(j);
        }

        var tails = new List<Match>();
        for (var i = start; i < x; i++)
        {
            if (!positions.TryGetValue(a[i], out var queue) || !queue.TryDequeue(out var j))
            {
                continue;
            }

            var lo = 0;
            var hi = tails.Count;
            while (lo < hi)
            {
                var mid = lo + ((hi - lo) / 2);
                if (tails[mid].J < j)
                {
                    lo = mid + 1;
                }
                else
                {
                    hi = mid;
                }
            }

            var match = new Match(i, j, lo == 0 ? null : tails[lo - 1]);
            if (lo == tails.Count)
            {
                tails.Add(match);
            }
            else
            {
                tails[lo] = match;
            }
        }

        var result = new List<Change>();
        for (var match = tails.LastOrDefault(); match != null; match = match.Previous)
        {
            if (match.I + 1 < x || match.J + 1 < y)
            {
                result.Add(new(match.I + 1, x, match.J + 1, y));
            }

            x = match.I;
            y = match.J;
        }

        if (start < x || start < y)
        {
            result.Add(new(start, x, start, y));
        }

        result.Reverse();
        return result;
    }

    private sealed record Change(int A, int OldEnd, int B, int NewEnd);
    private sealed record Match(int I, int J, Match? Previous);
}
