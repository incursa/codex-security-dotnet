"""Check what a consumer receives in the package archive."""
from io import BytesIO
import json
from pathlib import Path
import runpy
import unittest
import xml.etree.ElementTree as ET
from zipfile import ZipFile

CHECK = runpy.run_path(str(Path(__file__).with_name("check-package-consumer.py")))
PACKAGE = CHECK["CORE"]
ROOT = CHECK["ROOT"]
URL = CHECK["PROJECT_URL"]


class PackagePageTests(unittest.TestCase):
    def setUp(self):
        self.metadata = ET.fromstring(f"""
            <metadata>
              <projectUrl>{URL}</projectUrl>
              <repository type="git" url="{URL}" />
              <icon>icon.png</icon>
              <readme>README.md</readme>
              <license type="expression">Apache-2.0</license>
              <description>Import reports and evaluate policies.</description>
              <tags>codex security openai dotnet</tags>
            </metadata>""")
        self.files = {name: (ROOT / path).read_bytes() for name, path in CHECK["ASSETS"].items()}

    def check(self):
        with ZipFile(BytesIO(), "w") as package:
            for name, content in self.files.items():
                package.writestr(name, content)
            CHECK["check_package_page"](package, self.metadata, PACKAGE)

    def test_valid_archive(self):
        self.check()

    def test_missing_incorrect_or_undeclared_icon(self):
        original = self.files.pop("icon.png")
        with self.assertRaisesRegex(ValueError, "icon"):
            self.check()
        self.files["icon.png"] = b"placeholder"
        with self.assertRaisesRegex(ValueError, "icon"):
            self.check()
        self.files["icon.png"] = original
        self.metadata.remove(self.metadata.find("icon"))
        with self.assertRaisesRegex(ValueError, "icon"):
            self.check()

    def test_legacy_icon_is_not_packed_alongside_the_current_icon(self):
        self.files["package-icon.png"] = b"old"
        with self.assertRaisesRegex(ValueError, "icon"):
            self.check()

    def test_wrong_project(self):
        self.metadata.find("projectUrl").text = "https://example.com"
        with self.assertRaisesRegex(ValueError, "public project"):
            self.check()

    def test_incorrect_documentation_or_legal_files(self):
        for name in ("README.md", "LICENSE", "NOTICE.md"):
            with self.subTest(name=name):
                self.files[name] = b"changed"
                with self.assertRaisesRegex(ValueError, name):
                    self.check()
                self.files[name] = (ROOT / name).read_bytes()

    def test_missing_or_placeholder_metadata(self):
        for key, text in (("description", "Package Description"), ("description", " "),
                          ("tags", "dotnet"), ("license", "MIT"), ("readme", "wrong.md")):
            node = self.metadata.find(key)
            original = node.text
            node.text = text
            with self.subTest(key=key, text=text), self.assertRaises(ValueError):
                self.check()
            node.text = original

    def test_tool_requires_dotnet_tool_type_and_command(self):
        metadata = ET.fromstring('<metadata><version>1.2.3</version><packageTypes>'
                                 '<packageType name="DotnetTool"/></packageTypes></metadata>')
        member = "tools/net10.0/any/DotnetToolSettings.xml"
        settings = (b'<DotNetCliTool Version="1"><Commands><Command Name="codex-security" '
                    b'EntryPoint="codex-security.dll" Runner="dotnet"/></Commands></DotNetCliTool>')

        core = CHECK["CORE"]
        target = {"codex-security/1.2.3": {"dependencies": {core: "1.2.3"}}, f"{core}/1.2.3": {}}
        deps = {"runtimeTarget": {"name": "net10.0"}, "targets": {"net10.0": target}, "libraries": target}
        runtime = {"runtimeOptions": {"tfm": "net10.0"}}

        def check(xml):
            with ZipFile(BytesIO(), "w") as package:
                for path in CHECK["build_sources"](ROOT, CHECK["CLI"]):
                    files = {member: xml, "tools/net10.0/any/codex-security.deps.json": json.dumps(deps),
                             "tools/net10.0/any/codex-security.runtimeconfig.json": json.dumps(runtime)}
                    package.writestr(path, files.get(path, b"fixture"))
                CHECK["check_layout"](package, metadata, CHECK["CLI"])

        check(settings)
        with self.assertRaisesRegex(ValueError, "command"):
            check(settings.replace(b"codex-security.dll", b"other.dll"))
        target["codex-security/1.2.3"]["dependencies"][core] = "1.2.2"
        with self.assertRaisesRegex(ValueError, "bundled dependency"):
            check(settings)
        metadata.remove(metadata.find("packageTypes"))
        with self.assertRaisesRegex(ValueError, "package type"):
            check(settings)
