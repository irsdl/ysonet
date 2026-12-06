# Build the Wine container

CI build ZIPs and future release ZIPs made from this source include this file
as `DOCKER.md` and the matching `Dockerfile`. For the newest branch build,
download the `ysonet-<commit>` artifact from a successful CI Build run (GitHub
sign-in required), extract it, and then extract its `ysonet-ci.zip` into a
clean directory. For a published version, extract the release ZIP directly.
Open a terminal in the directory containing `ysonet.exe` and `Dockerfile`:

```sh
docker build -t ysonet-wine:local .
docker run --rm --network none ysonet-wine:local --list gadgets
```

The build copies the executable and dependencies from that same ZIP. Use the CI
artifact for the newest pushed commit, or a release ZIP that contains this recipe.
Do not build with the repository root as context: ignored content may belong to
a separate private checkout. On an ARM host, Docker needs amd64 emulation.

To write a payload file into your current directory, mount an output directory
explicitly. The container writes to `/out`:

```sh
docker run --rm --network none -v "$(pwd)/output:/out" ysonet-wine:local \
  -g ObjectDataProvider -f Json.Net -c 'echo example' -o raw --outputpath /out/payload.json
```

On Windows PowerShell, use `${PWD}/output:/out` for the mount argument and create
the `output` directory first. The examples use `--network none` because they do
not need network access; omit that flag only for a task that does.

## Current limits

This is a Linux/amd64 Wine image for payload generation. `-t` and `--testclr2`
run inside Wine, not on a Windows target. Some effects need Windows components
absent from the image. PSObject payload generation works, but PSObject `-t` does
not complete here. A failed or silent local self-test says nothing about the
payload's effect on a Windows target. The CLI prints a notice to stderr when a
local self-test is requested in the image.

The base image is pinned to the tested September 2026 digest. The finished image
is about 6.9 GB. It does not contain Windows PowerShell's Management
Infrastructure files, and other local effects may have runtime-specific limits.
The published v2026.9.2 release missed four PSObject generation paths under Wine;
current source fixes those paths without adding another DLL to the image. A
local 17-formatter sweep generated all 212 Windows-successful combinations on
this pinned base; the CI container smoke gate covers the named representative
paths, not that full sweep.

No prebuilt YSoNet image is published. The base contains Microsoft .NET
Framework, whose redistribution rights in a derived public Wine image need a
separate review. Do not copy DLLs from a developer's Windows installation into
a distributed image.

## Maintainer check

CI builds the container from the exact packaged Release ZIP after packaged
NORMAL passes, then runs `tools/container/smoke.py` with networking disabled.
The release ZIP carries the same Dockerfile and instructions. A local check can
use a clean extraction of a package produced by `tools/ci/test_gate.py package`:

```text
python tools/ci/test_gate.py package ysonet/bin/Release temp/ysonet-container.zip
python -m zipfile -e temp/ysonet-container.zip temp/ysonet-container
docker build -t ysonet-wine:local temp/ysonet-container
python tools/container/smoke.py ysonet-wine:local
```
