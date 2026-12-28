# NuGet release qualification

**Unsigned qualification is available. Signed promotion is blocked pending central registration and tool support.**

All three packages target .NET 10 and share one version and source commit.

| Package | Payload |
| --- | --- |
| `Incursa.OpenAI.CodexSecurity` | Core DLL and XML documentation in `lib/net10.0/` |
| `Incursa.OpenAI.CodexSecurity.Extensions` | Extensions DLL and XML documentation in `lib/net10.0/`, with dependencies on core, dependency injection abstractions and options |
| `Incursa.OpenAI.CodexSecurity.Cli` | A `DotnetTool` with the `codex-security` command in `tools/net10.0/any/` |

The CLI bundles the same core DLL as the library. Its two DLLs have embedded
debug symbols. During pack, [ToolSymbols.targets](../eng/ToolSymbols.targets)
extracts the portable PDBs for the standalone copies in the tool. The other
three files are `DotnetToolSettings.xml`, `codex-security.deps.json` and
`codex-security.runtimeconfig.json`.

## Qualify unsigned packages

Run **Qualify public NuGet packages** from a fresh dispatch on protected
public `main`. Enter a stable `x.y.z` package version and leave both signing
inputs off. Ordinary pull requests and pushes to main use a CI version suffix.
Only dispatches with a requested version exercise the offline handoff against
the actual build artifacts.

CI produces `nuget-packages`, `build-test` and `pack-evidence`. Check
`commit.txt`, `SHA256SUMS`, `dependencies.json` and `assembly-inputs.json`
together. The inventory accounts for four DLL paths and three distinct
assemblies. The build checks the unsigned archives against Release outputs,
the signing profile, and the root README, icon, license and notice. A clean
consumer compiles against both libraries and verifies the selected compile
assets. A separate local tool install compares all seven files and runs
`codex-security --help`.

To reproduce qualification from a clean checkout with .NET 10 and Python 3.11
or newer, use an empty package output directory and the same version for
restore, build and pack. Restore records the project versions in the CLI's
dependency graph.

```bash
version=0.17.0
solution=Incursa.OpenAI.CodexSecurity.slnx
python3 eng/check-nuget-credentials.py --base HEAD
python3 -B -m unittest discover -s eng -p 'test_*.py'
dotnet restore "$solution" --configfile NuGet.config -p:Version="$version"
dotnet build "$solution" -c Release --no-restore -p:Version="$version"
dotnet test "$solution" -c Release --no-build
dotnet pack "$solution" -c Release --no-build -o nupkgs -p:Version="$version"
python3 eng/check-package-consumer.py --packages nupkgs --evidence artifacts/pack-evidence \
  --check-build-outputs --expected-version "$version" --expected-commit "$(git rev-parse HEAD)"
python3 -B eng/test_batch_handoff.py nupkgs "$version" "$(git rev-parse HEAD)"
```

## Signing boundary

The protected promotion path requires `0.17.0`, `SIGNED_RELEASES_ONLY=true`,
`request_signed_promotion=true` and `sign_only=false`. Reruns and sign-only
requests are ineligible. Promotion requires the version to be unused across
all three IDs on NuGet.org. The construction job verifies the pinned guard
and profile hashes, binds the package bytes to the qualified hashes, uploads
one candidate and attests its ZIP. Successful guard readback is required
before any handoff to central review. The producer has no publication step.

The offline tests simulate artifact transport and run the complete candidate
builder. They check the manifest, qualified bytes and rejection of substituted
inputs. Two expected failures describe the current central guard behavior.

1. `producer_batch_guard.py` rejects the canonical profile digest with
   `Unreviewed batch ownership record` before any readback request.
2. The separate archive check reaches the library-only DLL rule. Both
   libraries pass individually. The tool fails with `Missing or unexpected assembly`
   because its entry point and bundled library live under `tools/`.

The proposed [ownership record](../.github/signing/producer-profile.json)
uses role `tool` for the entry assembly and `library` for the bundled core.
Central review must cover these roles, both tool paths, the `package_version`
input, and the repository, revision and version authorized for promotion.
When reviewed guards support the profile, refresh their pinned copies and
hashes and replace the expected failures with successful readback tests.
The handoff binding is SHA-256 of the profile serialized with Python
`json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()`.

Keep the batch intact. Signing must cover both copies of core, the Extensions
DLL and the tool entry assembly before the final package signatures. Verify
the signed outputs and repeat consumer checks against the final bytes.
Unsigned qualification evidence alone cannot authorize publication.
