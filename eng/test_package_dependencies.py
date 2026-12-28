"""Regression tests for direct dependencies, independent of transitive resolution."""
from copy import deepcopy
from pathlib import Path
import runpy
import unittest
import xml.etree.ElementTree as ET

CHECK = runpy.run_path(str(Path(__file__).with_name("check-package-consumer.py")))


class PackageTests(unittest.TestCase):
    def test_dependency_drift(self):
        versions = {node.get("Include"): node.get("Version")
                    for node in ET.parse(CHECK["ROOT"] / "Directory.Packages.props").iter("PackageVersion")}
        dependencies = [{"id": CHECK["CORE"], "version": "1.2.3"}]
        for name in ("Microsoft.Extensions.DependencyInjection.Abstractions", "Microsoft.Extensions.Options"):
            dependencies.append({"id": name, "version": versions[name]})
        package = {
            "version": "1.2.3",
            "packageDependencies": {"net10.0": dependencies},
            "frameworkReferences": {},
        }
        check = CHECK["check_direct_dependencies"]
        check(CHECK["EXTENSIONS"], package)
        for mutate in (
            lambda p: p["packageDependencies"]["net10.0"].pop(),
            lambda p: p["packageDependencies"]["net10.0"].append({"id": "Unexpected", "version": "1"}),
            lambda p: p["frameworkReferences"].update({"net10.0": ["Microsoft.AspNetCore.App"]}),
            lambda p: p["packageDependencies"].pop("net10.0"),
            lambda p: p.update(version="1.2.4"),
        ):
            changed = deepcopy(package)
            mutate(changed)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                check(CHECK["EXTENSIONS"], changed)

    def test_core_and_tool_have_no_direct_dependencies(self):
        check = CHECK["check_direct_dependencies"]
        for identity, groups in ((CHECK["CORE"], {"net10.0": []}), (CHECK["CLI"], {})):
            package = {"packageDependencies": groups, "frameworkReferences": {}}
            check(identity, package)
            groups["net10.0"] = [{"id": CHECK["CORE"], "version": "1.2.3"}]
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                check(identity, package)
