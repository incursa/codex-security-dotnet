"""Exercise candidate construction and readback without GitHub or a signing service."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

SIGNING = Path(__file__).resolve().parents[1] / ".github/signing"
PROFILE = json.loads((SIGNING / "producer-profile.json").read_bytes())
PREPARE = runpy.run_path(str(SIGNING / "prepare-nuget.py"))
BATCH = runpy.run_path(str(SIGNING / "producer_batch_guard.py"))
REPO = PROFILE["repository"]
REPO_ID = PROFILE["repository_id"]
CLI = "Incursa.OpenAI.CodexSecurity.Cli"
MANIFEST = "release-manifest.json"


def archive(files):
    result = io.BytesIO()
    with ZipFile(result, "w") as bundle:
        for name, data in files.items():
            bundle.writestr(name, data)
    return result.getvalue()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class BatchTests(unittest.TestCase):
    package_dir = None
    version = "1.2.3"
    commit = "a" * 40

    def packages(self):
        if self.package_dir is not None:
            return {path.name: path.read_bytes() for path in self.package_dir.iterdir()}
        files = {}
        for package in PROFILE["packages"]:
            identity = package["id"]
            spec = (f"<package><metadata><id>{identity}</id>"
                    f"<version>{self.version}</version>"
                    f'<repository type="git" url="https://github.com/{REPO}" commit="{self.commit}"/>'
                    "</metadata></package>")
            files[f"{identity}.{self.version}.nupkg"] = archive({
                f"{identity}.nuspec": spec,
                **{member["path"]: member["framework"] for member in package["members"]},
            })
        return files

    def setUp(self):
        self.files = self.packages()
        self.env = dict(
            GITHUB_REPOSITORY=REPO, GITHUB_REPOSITORY_ID=str(REPO_ID), GITHUB_SHA=self.commit,
            GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1", GITHUB_RUN_ID="123",
            GITHUB_WORKFLOW_REF=f"{REPO}/{PROFILE['workflow']}@refs/heads/main", GITHUB_WORKFLOW_SHA=self.commit,
            GITHUB_REF="refs/heads/main", GITHUB_REF_PROTECTED="true", SOURCE_ARTIFACT="456",
            SIGNED_ONLY="true", SIGN_ONLY="false", PROMOTION="true", REQUESTED_VERSION=self.version,
            QUALIFIED=json.dumps({name: sha(data) for name, data in self.files.items()}),
            PROFILE="nuget-packages", BUILD_ARTIFACT="nuget-packages",
        )
        self.event = {
            "repository": dict(full_name=REPO, id=REPO_ID, private=False, fork=False, default_branch="main"),
            "inputs": dict(package_version=self.version, sign_only="false", request_signed_promotion="true"),
        }

    def record(self, name, payload):
        return dict(id=456, name=name, expired=False, size_in_bytes=len(payload), digest="sha256:" + sha(payload),
                    workflow_run=dict(id=123, head_sha=self.commit, head_branch="main",
                                      repository_id=REPO_ID, head_repository_id=REPO_ID))

    def prepare(self, **changes):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        data = archive(self.files)
        record = self.record("nuget-packages", data) | changes

        def download(command, *, stdout, check):
            self.assertEqual(command, ["gh", "api", f"repos/{REPO}/actions/artifacts/456/zip"])
            stdout.write(data)

        listing = json.dumps(dict(total_count=1, artifacts=[record]))
        with (patch.dict(PREPARE["ENV"], self.env | dict(RUNNER_TEMP=str(root)), clear=True),
              patch("subprocess.check_output", return_value=listing), patch("subprocess.run", download)):
            try:
                PREPARE["main"]()
            except ValueError:
                self.assertFalse((root / "candidate").exists())
                raise
        return {path.name: path.read_bytes() for path in (root / "candidate").iterdir()}

    def check_archive(self, files):
        data = archive(files)
        BATCH["check_archive"](data, PROFILE, self.version, "public", self.env | dict(SOURCE_DIGEST=sha(data)))

    def test_public_candidate_preserves_qualified_bytes_and_source(self):
        files = self.prepare()
        manifest = json.loads(files.pop(MANIFEST))
        self.assertEqual(files, self.files)
        self.assertEqual(manifest["sourceRepository"], "incursa/codex-security-dotnet")
        self.assertEqual(manifest["sourceCommitSha"], self.commit)
        self.assertEqual(manifest["artifactKind"], "nuget-packages")
        self.assertEqual(manifest["schemaVersion"], 1)
        self.assertEqual(manifest["releaseVersion"], self.version)
        self.assertEqual(manifest["artifactMetadata"], {"publicationDestination": "public"})
        self.assertEqual(manifest["evidence"], [])
        BATCH["validate_items"](PROFILE, manifest, self.version)
        self.assertEqual({item["file"]: item["sha256"] for item in manifest["artifacts"]},
                         json.loads(self.env["QUALIFIED"]))

    def test_readback_stops_before_download_until_central_registration(self):
        data = archive(self.prepare())
        with patch.object(BATCH["guard"], "api") as api:
            with self.assertRaisesRegex(ValueError, "^Unreviewed batch ownership record$"):
                BATCH["candidate"](PROFILE, self.event, self.env | dict(SOURCE_DIGEST=sha(data)))
            api.assert_not_called()

    def test_library_guard_accepts_libraries_but_rejects_dotnet_tool(self):
        files = self.prepare()
        for package in PROFILE["packages"]:
            identity = package["id"]
            payload = files[f"{identity}.{self.version}.nupkg"]
            policy = dict(identity=identity, frameworks=[m["framework"] for m in package["members"]])
            with self.subTest(identity=identity), ZipFile(io.BytesIO(payload)) as bundle:
                self.assertCountEqual([n for n in bundle.namelist() if n.lower().endswith(".dll")],
                                      [m["path"] for m in package["members"]])
                if identity == CLI:
                    with self.assertRaisesRegex(ValueError, "^Missing or unexpected assembly$"):
                        BATCH["guard"].check_package(payload, policy, self.version)
                else:
                    BATCH["guard"].check_package(payload, policy, self.version)
        with self.assertRaisesRegex(ValueError, "^Missing or unexpected assembly$"):
            self.check_archive(files)

    def test_unqualified_bytes_or_intent_cannot_enter_the_batch(self):
        for change in (dict(SIGNED_ONLY="false"), dict(PROMOTION="false"), dict(SIGN_ONLY="true"),
                       dict(GITHUB_SHA="0" * 40), dict(GITHUB_REPOSITORY="unrelated/repository"),
                       dict(REQUESTED_VERSION="1.0.0-beta"), dict(QUALIFIED="{}")):
            with self.subTest(change=change), patch.dict(self.env, change), self.assertRaises(ValueError):
                self.prepare()
        self.files[next(iter(self.files))] += b"changed"
        with self.assertRaisesRegex(ValueError, "qualified batch"):
            self.prepare()

    def test_already_signed_inputs_are_rejected_even_with_matching_evidence(self):
        for name, payload in self.files.items():
            with ZipFile(io.BytesIO(payload)) as bundle:
                data = archive({n: bundle.read(n) for n in bundle.namelist()} | {".signature.p7s": b"fixture"})
            hashes = json.loads(self.env["QUALIFIED"]) | {name: sha(data)}
            with (self.subTest(package=name), patch.dict(self.files, {name: data}),
                  patch.dict(self.env, QUALIFIED=json.dumps(hashes)), self.assertRaisesRegex(ValueError, "signed")):
                self.prepare()

    def test_stale_or_unrelated_build_artifact_fails(self):
        for change in (dict(expired=True), dict(name="nuget-packages-attempt-2"),
                       dict(digest="sha256:" + "0" * 64), dict(size_in_bytes=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.prepare(**change)
        with patch.dict(self.env, GITHUB_RUN_ATTEMPT="2"), self.assertRaisesRegex(ValueError, "Fresh build"):
            self.prepare()

    def test_incomplete_or_substituted_candidate_fails_even_with_new_zip_digest(self):
        files = self.prepare()
        for name in self.files:
            with self.subTest(missing=name), self.assertRaisesRegex(ValueError, "Unexpected request contents"):
                self.check_archive({key: value for key, value in files.items() if key != name})
            # Exercise the digest check before the library-only guard sees the tool.
            manifest = json.loads(files[MANIFEST])
            manifest["artifacts"].sort(key=lambda item: item["file"] != name)
            with self.subTest(replaced=name), self.assertRaisesRegex(ValueError, "Wrong package digest"):
                self.check_archive(files | {name: b"other bytes", MANIFEST: json.dumps(manifest)})

    def test_wrong_source_or_intent_rejected_by_archive_check(self):
        files = self.prepare()
        manifest = json.loads(files[MANIFEST])
        for change in (dict(artifactMetadata={}), dict(sourceCommitSha="0" * 40), dict(releaseVersion="bad")):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "source or destination mismatch"):
                self.check_archive(files | {MANIFEST: json.dumps(manifest | change)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", type=Path)
    parser.add_argument("version")
    parser.add_argument("commit")
    args = parser.parse_args()
    BatchTests.package_dir = args.packages
    BatchTests.version = args.version
    BatchTests.commit = args.commit
    print("Offline qualification only. Expect unregistered ownership and unsupported tool layout.", flush=True)
    unittest.main(argv=[__file__])
