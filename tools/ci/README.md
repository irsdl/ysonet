# Behavioral CI gates

Both workflows build Debug with `RunYsonetTests=false`, then explicitly run NORMAL
so the log and environment evidence survive a failed test. Branch pushes, pull
requests, and manual CI runs also run NORMAL against an extracted Release ZIP.
After packaged NORMAL succeeds, CI downloads that same ZIP into a Linux job,
builds the bundled Dockerfile, runs offline container smoke checks, and confirms
the image executable has the packaged ZIP's SHA-256 hash. The downloadable CI
artifact and future release ZIPs both carry `Dockerfile` and `DOCKER.md` so
users can build an image from the matching executable. No derived image is
published; see [the Wine container guide](../container/README.md).
The publishing workflow requires FULL against its Release ZIP before creating a tag
or publishing. The ZIP tested is the artifact uploaded; testing does not modify it.

Run the same gates locally on Windows with Python 3.10+ (standard library only),
a restored solution, and Visual Studio MSBuild:

```powershell
python -m unittest discover -s tools/ci -v
msbuild ysonet.sln -p:Configuration=Debug -p:RunYsonetTests=false
python tools/ci/test_gate.py run --tier normal --report temp/ci-reports/debug-normal
msbuild ysonet.sln -p:Configuration=Release
python tools/ci/test_gate.py package ysonet/bin/Release temp/ysonet-ci.zip
python tools/ci/test_gate.py run --tier normal --package temp/ysonet-ci.zip --report temp/ci-reports/package-normal
# Publication requires FULL. Run it after the narrower checks pass.
python tools/ci/test_gate.py run --tier full --package temp/ysonet-ci.zip --report temp/ci-reports/package-full
python tools/ci/test_gate.py summary --reports temp/ci-reports --expect debug-normal package-full
```

Choose a fresh ZIP path for a new packaging attempt; packaging refuses to overwrite
an existing archive. A run replaces only its own previous report files before starting,
so an interrupted retry cannot reuse a previous successful result.

CI restores Microsoft's build-only
[NET40 reference assemblies 1.0.3](https://www.nuget.org/packages/Microsoft.NETFramework.ReferenceAssemblies.net40/1.0.3)
and passes their directory as `Net40ReferenceDir` to both builds. This keeps the
test-only .NET 4.0 host build independent of the targeting packs installed on the
hosted image. It does not change the product's .NET Framework 4.7.2 target or ship
reference assemblies in the ZIP. Locally, the installed .NET 4.0 targeting pack remains
the default; the same MSBuild property accepts a restored reference-package directory.

## What is required to pass

Each run uses `--strict-env`. A pass requires the runner to exit successfully, finish
the requested tier, report at least one passing check, report no failed or environment-skipped
checks, and produce a **clean** environment verdict. The console totals must agree
with the completed status file. FULL also needs its execution marker in the log.
Missing, truncated, timed-out, or contradictory results fail the gate.

A skipped check is unverified. An unavailable prerequisite fails the CI/release gate
without forcing that check to run. Inspect the environment evidence and fix the runner
setup; do not loosen an assertion to make the build green. NORMAL and FULL do not
include the separate OOB, DoS, LEGACY, or NET40 tiers. Inherited environment opt-ins
for those tiers are cleared by this wrapper.

The runner also emits cell-level `[skip]` diagnostics outside its environment counter,
for example for a Mono-specific chain on Windows. These remain explicit unverified
cells in the JSON and Markdown reports and are never added to the pass count. A green
gate means the required tier completed under the runner's existing assertions; it does
not mean every catalogue cell fired on this platform.

## Testing the package

The ZIP is extracted into a fresh temporary directory, whose canonical path is
used to launch the runner. Windows short-path aliases can make the CLR load a
second copy of a test assembly, splitting its static witness counters. Only the test runner, windowless sink, and test-only .NET 4.0 host/config are copied
from the Release test builds. NORMAL probes that host to prove it refuses a newer
replacement CLR; this does not enable the separate NET40 VM tier. The test runner receives
a copy of the *packaged* `ysonet.exe.config` for the same binding redirects. Product
DLLs, CLR2/CLR4 hosts, payload source fixtures, and the shipped skill all come from the
ZIP. A missing dependency cannot be supplied accidentally from the build directory.
`YSONET_REPO_ROOT` provides checkout access for source/documentation checks.

The archive is hashed before and after testing. Test harness files are rejected from
the package, and the extracted copy is removed after the run. The original ZIP is
never rewritten by the tests.

## Reports

Each report folder contains `runner.log`, `status.txt` when the runner started,
`result.json`, and `summary.md`. The summary retains failed row names, skipped checks,
capability evidence, and the environment verdict. `test-results.md` combines the
expected runs and labels absent reports **NOT RUN / UNVERIFIED**.

Both workflows write that summary to the Actions job summary and upload the report
folders with `if: always()`, including after a failed test. Releases also attach
`test-results.md` inside the verification ZIP. A timeout kills the Windows test process tree;
a job-level timeout leaves additional time for reporting and artifact upload.

These checks establish behavior on the runner's installed runtime and capabilities.
They do not establish compatibility with every target application or every .NET version.

## Release evidence

Every gate requires a fresh runtime evidence export and checks that the public source
state stayed unchanged. Reports include JSON, CSV and an offline searchable HTML
matrix. Per-phase observations are never inferred from a green suite. See
[runtime evidence](../../docs/runtime-evidence.md) for its coverage and status semantics.

After packaged FULL, create sidecars with the ZIP in the output directory:

```powershell
python tools/ci/release_evidence.py create --archive temp/ysonet-ci.zip --report temp/ci-reports/package-full --output temp --version (Get-Content VERSION -Raw).Trim()
python tools/ci/release_evidence.py verify temp
```

Source edits after the test invalidate its evidence, so finish edits before the gate.
Local sidecars are explicitly unsigned. The publishing workflow adds `--official`,
which requires a clean checkout at `GITHUB_SHA`, a trusted release event and packaged
FULL. It creates an attestation with the pinned `actions/attest` action only after
verifying all six checksummed subjects; an attestation failure blocks publication.
It then runs `release_evidence.py bundle --archive <program.zip> --summary
<test-results.md> --attestation <action-bundle.jsonl>`. The packager verifies the
original six subjects, preserves the evidence and original attestation in a
`<program-stem>-verification.zip`, and replaces the outer `SHA256SUMS` with exactly
the two final ZIPs. The original six-subject list lives inside the verification ZIP.
The program ZIP is never rewritten. Existing verification ZIPs are not overwritten.

The workflow attests both final ZIPs and verifies their workflow identity before
publication. It uploads exactly the program ZIP, verification ZIP and `SHA256SUMS`,
using a draft so an upload failure cannot publish an incomplete release. After
publication it checks the exact asset names, downloads all three, compares the
checksum list to the built one, and verifies both ZIP hashes and attestations.
The repository's **Enable release immutability** setting locks future releases
when published; the action's `immutableCreate` input only supplies the draft-first
upload sequence and does not enable that repository setting.

The packager also writes `release-verification.md` in the output directory. The
release-body assembler prepends this generated download link, actual packaged-FULL
counts and collapsible verification instructions to the complete sponsor and upgrade
notes. Do not hand-edit this fragment or claim that provenance proves universal safety.
The ordinary CI workflow has no signing permissions and publishes unsigned NORMAL
observations. Both workflows upload only named release files.

[Release verification](../../docs/release-verification.md) explains consumer checks,
component inventory scope, the Release transform and provenance limitations.

## Follow up after a push

After every authorized push, follow the Actions runs for the **full pushed commit
SHA** until completion. Check CI Build and Documentation site, inspect failed logs,
and report links and actual outcomes. Queued, skipped, or unrun checks are not passes.
Do not finish at "pushed" or assume a local pass proves the hosted build passed.

When the push includes a VERSION bump:

1. Before pushing, validate that version's notes with
   `python tools/docs/check_docs.py release <version>`. Review their accuracy as well
   as structure; never invent test results. VERSION remains the version authority.
2. Follow Tag, Build & Publish Release through its Debug NORMAL, packaged FULL,
   attestation, and publication gates. Fix ordinary failures without weakening gates;
   follow the environment-verdict policy for suspect results.
3. If the fix does not change VERSION, dispatch `tag-build-release.yml` on the fixed
   branch with `create_tag=true` after verifying the intended SHA. Re-running the old
   failed run uses the old source. Check for an existing tag first; never move a
   published tag to bypass its source-commit check.
4. Verify the published release is not a draft, its tag resolves to the tested SHA,
   and its version, notes, ZIP and all companion assets match
   [release verification](../../docs/release-verification.md). Download the assets,
   run the checksum verifier, and verify their signed attestation.
5. Follow the release-triggered Documentation site deployment too. Confirm the live
   release notes and latest-download link, then report the release and run URLs.
   Follow [maintainer publication](../site/README.md#maintainer-publication).
   Publication uses this workflow from `master`, without a separate publishing
   branch. Report pending updates or failed deployment explicitly; a local build
   alone does not prove the website is live.

This follow-up does not authorize an otherwise unrequested push or version bump.
Keep one procedure here; agent instructions should link to it rather than copy it.
