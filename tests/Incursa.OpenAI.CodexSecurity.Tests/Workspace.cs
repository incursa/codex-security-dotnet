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

namespace Incursa.OpenAI.CodexSecurity.Tests;

public sealed class Workspace : IDisposable
{
    // Hosted output must be outside any enclosing checkout, including the temporary directory itself.
    private readonly DirectoryInfo root = OperatingSystem.IsLinux() && Path.Exists(Path.Combine(Path.GetTempPath(), ".git"))
        ? Directory.CreateDirectory(Path.Combine("/var/tmp", Guid.NewGuid().ToString("N")), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute)
        : Directory.CreateTempSubdirectory();

    public static Finding Sample => new("F1", "O1", "source.check", "Check access", "Verify scope",
        new(SeverityLevel.High), [new("src/a b.cs", 5, 8)], "Add a check.")
    {
        Taxonomy = new("access", ["CWE-22"]),
        Confidence = new(ConfidenceLevel.High, "Test evidence"),
    };

    public static FindingsDocument Document => new("scan", [Sample]);

    public string Root => root.FullName;

    public string Write(string path, string text = "test")
    {
        var file = Path.Combine(Root, path);
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, text);
        return file;
    }

    public void Dispose() => root.Delete(true);
}
