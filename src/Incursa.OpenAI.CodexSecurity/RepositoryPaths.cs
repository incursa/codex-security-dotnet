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

internal static class RepositoryPaths
{
    internal static string Normalize(string path, bool allowRoot = true)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Any(char.IsControl) || path.StartsWith('/')
            || path.Contains('\\') || path.Contains(':') || path.Split('/').Contains(".."))
        {
            throw new InvalidTargetException($"Expected a repository-relative path without traversal: {path}");
        }

        var value = string.Join('/', path.Split('/').Where(p => p is not ("" or ".")));
        return value.Length != 0 ? value : allowRoot ? "." : throw new InvalidTargetException("Expected a file path.");
    }

    internal static string Root(string directory)
    {
        var root = Path.GetFullPath(directory);
        return Directory.Exists(root) ? root : throw new InvalidTargetException($"Repository does not exist: {root}");
    }

    internal static string Existing(string repository, string relative, bool hostedScope = false)
    {
        var path = repository;
        foreach (var part in Normalize(relative).Split('/'))
        {
            path = Path.Combine(path, part);
            if (new FileInfo(path).LinkTarget != null || (Path.Exists(path) && File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)))
            {
                var message = $"{relative} contains a symbolic link or another alias.";
                throw hostedScope ? new PreparationException("scope_alias", message) : new InvalidTargetException(message);
            }

            if (!Path.Exists(path))
            {
                var message = $"{relative} does not exist.";
                throw hostedScope ? new PreparationException("scope_missing", message) : new InvalidTargetException(message);
            }
        }

        return path;
    }

    internal static string[] Scope(IReadOnlyList<string> paths)
    {
        var values = paths.Select(p => Normalize(p)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        if (values.Length == 0 || (values.Length > 1 && values.Contains(".")))
        {
            throw new InvalidTargetException("Supply one or more paths, or the repository root alone.");
        }

        return values;
    }

    internal static bool Contains(string parent, string child) => parent == "." || parent == child ||
        child.StartsWith(parent + "/", StringComparison.Ordinal);

    internal static void CheckOutput(string repository, string directory)
    {
        var root = new DirectoryInfo(repository);
        for (var ancestor = root; ancestor != null; ancestor = ancestor.Parent)
        {
            if (Path.Exists(Path.Combine(ancestor.FullName, ".git")))
            {
                root = ancestor;
            }
        }

        var relative = Path.GetRelativePath(root.FullName, directory);
        if (!(relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) || Path.IsPathRooted(relative)))
        {
            throw new InvalidTargetException("Output must be outside the repository and enclosing worktrees.");
        }

        for (var parent = new DirectoryInfo(directory); parent != null; parent = parent.Parent)
        {
            if (parent.LinkTarget != null || File.Exists(parent.FullName))
            {
                throw new InvalidTargetException("Output path contains a link or file.");
            }
        }
    }
}
