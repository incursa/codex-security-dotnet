#!/usr/bin/env python3
"""Pack the solution or verify an existing nuget-packages artifact."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SOLUTION = "Incursa.OpenAI.CodexSecurity.slnx"
CORE = "Incursa.OpenAI.CodexSecurity"
EXTENSIONS = CORE + ".Extensions"
CLI = CORE + ".Cli"
LIBRARIES = (CORE, EXTENSIONS)
PACKAGE_IDS = {*LIBRARIES, CLI}
FRAMEWORK = "net10.0"
TOOL = "tools/net10.0/any/"
COMMAND = "codex-security"
NUGET_ORG = "https://api.nuget.org/v3/index.json"
PROJECT_URL = "https://github.com/incursa/codex-security-dotnet"
ASSETS = {"README.md": "README.md", "LICENSE": "LICENSE", "NOTICE.md": "NOTICE.md", "icon.png": "NuGet/icon.png"}
PROFILE = json.loads((ROOT / ".github/signing/producer-profile.json").read_bytes())


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def check_direct_dependencies(package_id, package):
    expected = {}  # The tool bundles core instead of declaring NuGet dependencies.
    if package_id == CORE:
        expected = {FRAMEWORK: []}
    elif package_id == EXTENSIONS:
        versions = {node.get("Include"): node.get("Version")
                    for node in ET.parse(ROOT / "Directory.Packages.props").iter("PackageVersion")}
        expected = {FRAMEWORK: [(CORE, package["version"])] + [
            (name, versions[name]) for name in ("Microsoft.Extensions.DependencyInjection.Abstractions",
                                               "Microsoft.Extensions.Options")]}
    actual = {framework: sorted((dep["id"], dep["version"]) for dep in deps)
              for framework, deps in package["packageDependencies"].items()}
    if actual != expected or package["frameworkReferences"]:
        raise ValueError(f"{package_id} unexpected dependencies or framework references: {package}")


def dependency_groups(metadata, section, child):
    groups = {}
    parents = metadata.findall("{*}" + section)
    if len(parents) > 1:
        raise ValueError(f"Duplicate {section}")
    for parent in parents:
        for group in parent:
            framework = group.get("targetFramework")
            if (not framework or framework in groups or group.tag.split("}")[-1] != "group"
                    or any(item.tag.split("}")[-1] != child for item in group)):
                raise ValueError(f"Invalid or duplicate group in {section}")
            groups[framework] = [item.attrib for item in group]
    return groups


def check_package_page(archive, metadata, package_id):
    repository, = metadata.findall("{*}repository")
    if (metadata.findtext("{*}projectUrl") != PROJECT_URL or repository.get("url") != PROJECT_URL
            or repository.get("type") != "git"):
        raise ValueError(f"{package_id} must link to the public project and Git repository.")
    license_metadata, = metadata.findall("{*}license")
    if license_metadata.get("type") != "expression" or license_metadata.text != "Apache-2.0":
        raise ValueError(f"{package_id} must declare the Apache-2.0 license expression.")
    description, = metadata.findall("{*}description")
    tags, = metadata.findall("{*}tags")
    required = {"codex", "security", "openai", "dotnet"}
    if package_id == CLI:
        required.add("dotnet-tool")
    if (not (description.text or "").strip() or description.text.strip().casefold() == "package description"
            or not required.issubset((tags.text or "").casefold().split())):
        raise ValueError(f"{package_id} requires a description and package tags.")
    if metadata.findtext("{*}icon") != "icon.png" or "package-icon.png" in archive.namelist():
        raise ValueError(f"{package_id} must declare the Incursa icon.")
    if metadata.findtext("{*}readme") != "README.md":
        raise ValueError(f"{package_id} must declare README.md.")
    for name, source in ASSETS.items():
        if archive.namelist().count(name) != 1 or archive.read(name) != (ROOT / source).read_bytes():
            raise ValueError(f"{package_id} must embed the repository copy of {name}.")


def build_sources(root, identity):
    project = root / "src" / identity
    output = project / "bin/Release" / FRAMEWORK
    if identity in LIBRARIES:
        return {f"lib/{FRAMEWORK}/{identity}.{ext}": output / f"{identity}.{ext}" for ext in ("dll", "xml")}
    return {
        TOOL + "DotnetToolSettings.xml": project / "obj/Release" / FRAMEWORK / "DotnetToolSettings.xml",
        TOOL + CORE + ".dll": root / "src" / CORE / "bin/Release" / FRAMEWORK / (CORE + ".dll"),
        **{TOOL + COMMAND + ext: output / (COMMAND + ext) for ext in (".dll", ".deps.json", ".runtimeconfig.json")},
        **{TOOL + name + ".pdb": output / "publish" / (name + ".pdb") for name in (COMMAND, CORE)},
    }


def check_tool_runtime(deps, config, version):
    entry = f"{COMMAND}/{version}"
    expected = {entry, f"{CORE}/{version}"}
    target = deps["targets"][deps["runtimeTarget"]["name"]]
    if (set(target) != expected or set(deps["libraries"]) != expected
            or target[entry]["dependencies"] != {CORE: version}
            or config["runtimeOptions"]["tfm"] != FRAMEWORK):
        raise ValueError("Tool runtime or bundled dependency does not match the release")


def check_layout(archive, metadata, identity):
    types = [node.get("name") for node in metadata.findall("{*}packageTypes/{*}packageType")]
    if types != (["DotnetTool"] if identity == CLI else []):
        raise ValueError(f"Unexpected package type for {identity}")
    expected = build_sources(ROOT, identity)
    actual = [name for name in archive.namelist()
              if name.startswith(("lib/", "tools/")) or name.lower().endswith(".dll")]
    if sorted(actual) != sorted(expected):
        raise ValueError(f"Unexpected payload for {identity}")
    if identity == CLI:
        settings = ET.fromstring(archive.read(TOOL + "DotnetToolSettings.xml"))
        command, = settings.findall("Commands/Command")
        if (settings.tag != "DotNetCliTool" or settings.get("Version") != "1"
                or command.attrib != {"Name": COMMAND, "EntryPoint": COMMAND + ".dll", "Runner": "dotnet"}):
            raise ValueError("Unexpected tool command or entry point")
        check_tool_runtime(json.loads(archive.read(TOOL + COMMAND + ".deps.json")),
                           json.loads(archive.read(TOOL + COMMAND + ".runtimeconfig.json")),
                           metadata.findtext("{*}version"))


def check_profile(identity, paths):
    packages = PROFILE["packages"]
    if sorted(p["id"] for p in packages) != sorted(PACKAGE_IDS):
        raise ValueError("Signing profile must cover exactly the three packages")
    record, = [p for p in packages if p["id"] == identity]
    members = [{"path": path, "framework": FRAMEWORK, "assembly": Path(path).stem,
                "role": "tool" if path == TOOL + COMMAND + ".dll" else "library"}
               for path in paths if path.endswith(".dll")]
    if (record["project"] != f"src/{identity}/{identity}.csproj" or record["assets"] != ["LICENSE", "NOTICE.md"]
            or sorted(record["members"], key=lambda m: m["path"]) != sorted(members, key=lambda m: m["path"])):
        raise ValueError(f"Signing profile disagrees with {identity} assembly inputs")


def check_build_outputs(package_dir, packages, expected_version, root=ROOT):
    """Compare the complete unsigned batch to the Release outputs before consumer restore."""
    versions = {item["version"] for item in packages.values()}
    if len(versions) != 1 or (expected_version and versions != {expected_version}):
        raise ValueError("Expected one matching version across all packages.")
    version, = versions
    expected = {f"{identity}.{version}.nupkg" for identity in PACKAGE_IDS}
    if set(packages) != PACKAGE_IDS or {p.name for p in package_dir.iterdir()} != expected:
        raise ValueError("Expected exactly the two libraries and the tool.")
    evidence = []
    for identity in sorted(PACKAGE_IDS):
        path = package_dir / f"{identity}.{version}.nupkg"
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Expected a regular package file: {path.name}")
        members = {"[Content_Types].xml", "_rels/.rels", identity + ".nuspec",
                   "package/services/metadata/core-properties/nuget.psmdcp"}
        sources = {name: root / source for name, source in ASSETS.items()}
        sources.update(build_sources(root, identity))
        with zipfile.ZipFile(path) as archive:
            if (sorted(archive.namelist()) != sorted(members | sources.keys()) or archive.comment or
                    any(item.filename != item.orig_filename or not item.file_size or item.extra or item.comment
                        or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)
                        for item in archive.infolist())):
                raise ValueError(f"Unexpected unsigned member inventory in {path.name}")
            metadata, = ET.fromstring(archive.read(identity + ".nuspec")).findall("{*}metadata")
            for key, value in (("id", identity), ("version", version), ("authors", "Incursa")):
                entry, = metadata.findall("{*}" + key)
                if entry.text != value:
                    raise ValueError(f"Unexpected {key} in {path.name}")
            outputs = {}
            for member, source in sources.items():
                data = archive.read(member)
                if data != source.read_bytes():
                    raise ValueError(f"Packed member differs from its build input: {member}")
                if member.endswith(".dll"):
                    outputs[member] = hashlib.sha256(data).hexdigest()
            check_profile(identity, outputs)
            evidence.append({"project": f"src/{identity}/{identity}.csproj", "package": path.name,
                             "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "assemblies": outputs})
    return evidence


def inspect_packages(package_dir, evidence_dir, expected_commit):
    packages = {}
    checksums = []
    for nupkg in sorted(package_dir.glob("*.nupkg")):
        with zipfile.ZipFile(nupkg) as archive:
            nuspec, = (name for name in archive.namelist() if name.endswith(".nuspec"))
            metadata, = ET.fromstring(archive.read(nuspec)).findall("{*}metadata")
            package_id = metadata.findtext("{*}id")
            if package_id not in PACKAGE_IDS or package_id in packages:
                raise ValueError(f"Unexpected or duplicate package ID: {package_id}")
            check_package_page(archive, metadata, package_id)
            check_layout(archive, metadata, package_id)
        version = metadata.findtext("{*}version")
        if not version:
            raise ValueError(f"Missing package version: {package_id}")
        repository = metadata.find("{*}repository")
        packages[package_id] = {
            "version": version,
            "licenseExpression": metadata.findtext("{*}license"),
            "repository": repository.attrib,
            "packageDependencies": dependency_groups(metadata, "dependencies", "dependency"),
            "frameworkReferences": dependency_groups(metadata, "frameworkReferences", "frameworkReference"),
        }
        check_direct_dependencies(package_id, packages[package_id])
        checksums.append(f"{hashlib.sha256(nupkg.read_bytes()).hexdigest()}  {nupkg.name}\n")

    if missing := PACKAGE_IDS - packages.keys():
        raise ValueError(f"Missing packages: {', '.join(sorted(missing))}")
    if len({package["version"] for package in packages.values()}) != 1:
        raise ValueError("Packages must report the same version.")
    commits = {package["repository"].get("commit", "") for package in packages.values()}
    if len(commits) != 1 or not re.fullmatch(r"[0-9a-f]{40}", next(iter(commits))):
        raise ValueError("Packages must report the same repository commit in their nuspecs.")
    commit = next(iter(commits))
    if expected_commit and commit != expected_commit:
        raise ValueError("Package repository commit does not match the expected SHA.")

    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8")
    (evidence_dir / "commit.txt").write_text(commit + "\n", encoding="utf-8")
    write_json(evidence_dir / "dependencies.json", packages)
    return packages


def write_consumer(project_dir, package_dir, packages, framework, public_feed):
    shutil.copyfile(ROOT / "global.json", project_dir / "global.json")
    config = ET.Element("configuration")
    sources = ET.SubElement(config, "packageSources")
    ET.SubElement(sources, "clear")
    ET.SubElement(sources, "add", key="nuget.org", value=NUGET_ORG)
    ET.SubElement(ET.SubElement(config, "fallbackPackageFolders"), "clear")
    if not public_feed:
        ET.SubElement(sources, "add", key="local", value=str(package_dir))
        mapping = ET.SubElement(config, "packageSourceMapping")
        local = ET.SubElement(mapping, "packageSource", key="local")
        for package_id in sorted(packages):
            ET.SubElement(local, "package", pattern=package_id)
        ET.SubElement(ET.SubElement(mapping, "packageSource", key="nuget.org"), "package", pattern="*")
    ET.ElementTree(config).write(project_dir / "NuGet.config", encoding="utf-8")

    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    ET.SubElement(properties, "TargetFramework").text = framework
    ET.SubElement(properties, "TreatWarningsAsErrors").text = "true"
    references = ET.SubElement(project, "ItemGroup")
    for package_id in LIBRARIES:
        ET.SubElement(references, "PackageReference", Include=package_id, Version=f"[{packages[package_id]['version']}]")
    ET.ElementTree(project).write(project_dir / "Consumer.csproj", encoding="utf-8")
    (project_dir / "PackageReferences.cs").write_text(
        """using Incursa.OpenAI.CodexSecurity;
using Incursa.OpenAI.CodexSecurity.Extensions;
using Microsoft.Extensions.DependencyInjection;

internal static class PackageReferences
{
    internal static IServiceCollection Register(IServiceCollection services, CodexSecurityClientOptions options)
        => services.AddCodexSecurity(o => o.CliPath = options.CliPath);
}
""", encoding="utf-8")


def check_compile_asset(assets, cache, archive_path, package_id, version, framework):
    key = f"{package_id}/{version}"
    member = f"lib/{framework}/{package_id}.dll"
    if set(assets["targets"][framework][key]["compile"]) != {member}:
        raise ValueError(f"Unexpected compile asset for {key} on {framework}")
    restored = cache / assets["libraries"][key]["path"] / member
    with zipfile.ZipFile(archive_path) as archive:
        if restored.read_bytes() != archive.read(member):
            raise ValueError(f"Restored assembly differs from {archive_path.name}: {member}")


def verify_consumer(package_dir, evidence_dir, packages, framework, public_feed):
    # Leave room for NuGet's generated HTTP cache names on Windows.
    with tempfile.TemporaryDirectory(prefix="consumer-") as folder:
        project_dir = Path(folder)
        write_consumer(project_dir, package_dir, packages, framework, public_feed)
        env = {
            **os.environ,
            "NUGET_PACKAGES": str(project_dir / "packages"),
            "NUGET_HTTP_CACHE_PATH": str(project_dir / "http-cache"),
        }
        print(f"Restoring and building the {framework} consumer.", flush=True)
        subprocess.run(
            ["dotnet", "restore", "Consumer.csproj", "--configfile", "NuGet.config", "--verbosity", "minimal"],
            cwd=project_dir, env=env, check=True,
        )
        for package_id in LIBRARIES:
            version = packages[package_id]["version"]
            name = f"{package_id}.{version}.nupkg"
            restored = project_dir / "packages" / package_id.lower() / version.lower() / name.lower()
            if restored.read_bytes() != (package_dir / name).read_bytes():
                raise ValueError(f"The restored package differs from the supplied artifact: {name}")
        subprocess.run(
            ["dotnet", "build", "Consumer.csproj", "-c", "Release", "--no-restore", "--verbosity", "minimal"],
            cwd=project_dir, env=env, check=True,
        )
        assets = json.loads((project_dir / "obj/project.assets.json").read_text(encoding="utf-8"))
        for package_id in LIBRARIES:
            version = packages[package_id]["version"]
            check_compile_asset(assets, project_dir / "packages", package_dir / f"{package_id}.{version}.nupkg",
                                package_id, version, framework)
        write_json(evidence_dir / f"resolved-{framework}.json", sorted(assets["targets"][framework]))
        verify_tool(project_dir, package_dir, evidence_dir, packages[CLI]["version"], env, public_feed)


def verify_tool(project_dir, package_dir, evidence_dir, version, env, public_feed):
    tools = project_dir / "tools"
    config = ET.Element("configuration")
    sources = ET.SubElement(config, "packageSources")
    ET.SubElement(sources, "clear")
    ET.SubElement(sources, "add", key="tool", value=NUGET_ORG if public_feed else str(package_dir))
    ET.ElementTree(config).write(project_dir / "tool.config", encoding="utf-8")
    subprocess.run(["dotnet", "tool", "install", CLI, "--version", version, "--tool-path", str(tools),
                    "--configfile", "tool.config"], cwd=project_dir, env=env, check=True)
    package = package_dir / f"{CLI}.{version}.nupkg"
    installed, = tools.rglob(COMMAND + ".dll")
    with zipfile.ZipFile(package) as archive:
        for member in build_sources(ROOT, CLI):
            if (installed.parent / Path(member).name).read_bytes() != archive.read(member):
                raise ValueError(f"Installed tool differs from the supplied artifact: {member}")
    executable = tools / (COMMAND + (".exe" if os.name == "nt" else ""))
    env.setdefault("DOTNET_ROOT", str(Path(shutil.which("dotnet")).resolve().parent))
    help_text = subprocess.check_output([executable, "--help"], cwd=project_dir, env=env, text=True, timeout=30)
    if COMMAND not in help_text or "scan " not in help_text or "import " not in help_text:
        raise ValueError("Unexpected codex-security --help output")
    (evidence_dir / "tool-help.txt").write_text(help_text, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", type=Path, help="verify existing .nupkg files instead of packing")
    parser.add_argument("--evidence", type=Path, help="directory for the package verification evidence")
    parser.add_argument("--check-build-outputs", action="store_true",
                        help="check the unsigned batch against this checkout's Release build")
    parser.add_argument("--expected-version", help="require this exact build version when checking outputs")
    parser.add_argument("--expected-commit", help="require this full Git SHA in package metadata")
    parser.add_argument("--public-feed", action="store_true",
                        help="restore from nuget.org and compare against the supplied signed packages")
    args = parser.parse_args()
    if args.check_build_outputs and args.public_feed:
        parser.error("Build output comparison requires the unsigned archives.")
    if args.expected_version and not args.check_build_outputs:
        parser.error("--expected-version requires --check-build-outputs")
    if args.public_feed and args.packages is None:
        parser.error("--public-feed requires --packages")

    output_root = ROOT / "artifacts/package-consumer"
    if args.packages is None or args.evidence is None:
        output_root.mkdir(parents=True, exist_ok=True)
        output_root = Path(tempfile.mkdtemp(prefix="run-", dir=output_root))
    package_dir = args.packages.resolve() if args.packages else output_root / "nupkgs"
    evidence_dir = args.evidence.resolve() if args.evidence else output_root / "pack-evidence"

    if args.packages is None:
        subprocess.run(
            ["dotnet", "restore", SOLUTION, "--configfile", "NuGet.config", "--verbosity", "minimal"],
            cwd=ROOT, check=True,
        )
        subprocess.run(
            ["dotnet", "pack", SOLUTION, "-c", "Release", "--no-restore", "-o", str(package_dir),
             "--verbosity", "minimal"],
            cwd=ROOT, check=True,
        )

    if args.check_build_outputs and not args.expected_commit:
        args.expected_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    packages = inspect_packages(package_dir, evidence_dir, args.expected_commit)
    if args.check_build_outputs:
        outputs = check_build_outputs(package_dir, packages, args.expected_version)
        write_json(evidence_dir / "assembly-inputs.json", outputs)
    verify_consumer(package_dir, evidence_dir, packages, FRAMEWORK, args.public_feed)
    print(f"Verified packages in {package_dir}. Evidence: {evidence_dir}")


if __name__ == "__main__":
    main()
