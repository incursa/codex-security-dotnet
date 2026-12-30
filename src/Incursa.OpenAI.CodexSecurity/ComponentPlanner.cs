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

namespace Incursa.OpenAI.CodexSecurity;

public sealed record PlannedComponent(string Name, IReadOnlyList<string> Paths);

public sealed record ComponentPlan(IReadOnlyList<PlannedComponent> Components);

public static class ComponentPlanner
{
    public static ComponentPlan NormalizeComponentPlan(string repository, ComponentPlan plan)
    {
        var root = RepositoryPaths.Root(repository);
        var names = new HashSet<string>(StringComparer.Ordinal);
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var selected = new HashSet<string>(comparer);
        var parents = new HashSet<string>(comparer);
        if (plan.Components.Count == 0)
        {
            throw new InvalidTargetException("Expected at least one component.");
        }

        return new(plan.Components.Select(component =>
        {
            if (string.IsNullOrWhiteSpace(component.Name) || !names.Add(component.Name.Trim()))
            {
                throw new InvalidTargetException("Component names must be nonempty and unique.");
            }

            var paths = RepositoryPaths.Scope(component.Paths.Select(p => Path.IsPathFullyQualified(p)
                ? RepositoryPaths.RelativePath(root, p).Replace(Path.DirectorySeparatorChar, '/')
                : p).ToArray());
            foreach (var path in paths)
            {
                RepositoryPaths.Existing(root, path);
                if (!selected.Add(path) || parents.Contains(path))
                {
                    throw new InvalidTargetException($"Overlapping component path: {path}");
                }

                var ancestor = path;
                while (ancestor != ".")
                {
                    var separator = ancestor.LastIndexOf('/');
                    ancestor = separator < 0 ? "." : ancestor[..separator];
                    if (selected.Contains(ancestor))
                    {
                        throw new InvalidTargetException($"Overlapping component path: {path}");
                    }

                    parents.Add(ancestor);
                }
            }

            return new PlannedComponent(component.Name.Trim(), paths);
        }).ToArray());
    }

    public static ComponentPlan PlanComponents(string repository, IEnumerable<string>? excludePaths = null)
    {
        var root = RepositoryPaths.Root(repository);
        var exclusions = (excludePaths ?? []).Select(p => RepositoryPaths.Normalize(p)).ToArray();
        var files = new List<string>();
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.TryPop(out var directory))
        {
            foreach (var entry in new DirectoryInfo(directory).EnumerateFileSystemInfos())
            {
                var path = RepositoryPaths.RelativePath(root, entry.FullName).Replace(Path.DirectorySeparatorChar, '/');
                if (entry.Name == ".git" || entry.Attributes.HasFlag(FileAttributes.ReparsePoint)
                    || exclusions.Any(e => RepositoryPaths.Contains(e, path)))
                {
                    continue;
                }

                if (entry is DirectoryInfo)
                {
                    pending.Push(entry.FullName);
                }
                else
                {
                    files.Add(path);
                }
            }
        }

        var components = files.Order(StringComparer.Ordinal)
            .GroupBy(p => p.Contains('/') ? p.Split('/')[0] : ".")
            .Select(g => new PlannedComponent(g.Key, g.ToArray())).ToArray();
        return NormalizeComponentPlan(root, new(components));
    }
}
