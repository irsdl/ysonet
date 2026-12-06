# Using YSoNet from Linux or macOS

YSoNet runs on Windows with .NET Framework 4.7.2 or newer 4.x. Use a Windows VM
or Windows machine for generation. On a Windows host, WSL can launch that same
Windows executable from a Linux shell.

| Your environment | Workflow |
|---|---|
| Linux or macOS workstation | Run the release inside a Windows VM, or use a Windows machine you can access. |
| Linux or macOS with Docker | Build the experimental Linux/amd64 Wine image from the `Dockerfile` in a new CI or release ZIP that includes it. No prebuilt YSoNet image is published. Local `-t` has limits described below. |
| Windows with WSL | Keep the extracted release on a Windows drive and launch its `.exe` from WSL. |
| Native Linux or macOS without Wine | No supported native YSoNet execution path is documented. |

## Windows VM or separate Windows machine

1. Use a Windows guest or machine with the required .NET Framework runtime.
   This guide assumes x64 Windows; Windows on ARM is not verified here.
2. Inside Windows, download and extract the whole
   [YSoNet release ZIP](getting-started.md#installation).
3. Open PowerShell in that folder and run `.\ysonet.exe -i`.
4. Use **Show ysonet command** to save a repeatable command, or generate into a
   file with `--outputpath payload.txt` and transfer that file back to your workstation.

Check your VM's guest architecture support before choosing a Windows image,
especially on Apple Silicon. This is a Windows workflow, not a claim that every
VM provider or architecture has been tested. You do not need a Linux or macOS
build toolchain to use the release inside Windows.

## Launch from WSL on a Windows host

First extract the ZIP onto a Windows drive. In your WSL shell, change to that
folder using its mounted-drive path, then run:

```bash
./ysonet.exe --list gadgets
./ysonet.exe -g ObjectDataProvider -h
./ysonet.exe -i
```

Keep the `.exe` suffix and the filename's case. These commands start a Windows
process using the Windows runtime and user account. WSL does not supply .NET
Framework or turn the program into a native Linux application.
[Microsoft documents this interoperability](https://learn.microsoft.com/en-us/windows/wsl/filesystems#run-windows-tools-from-linux).

To save output in the release folder:

```bash
./ysonet.exe -g ObjectDataProvider -f Json.Net -c 'echo ysonet-example' -o raw --outputpath payload.json
```

Relative file arguments are resolved by the Windows process. For an absolute
file argument, pass a Windows path; use `wslpath -w` to convert a Linux path to
an existing Windows-accessible file. A gadget's target-side path or URL is data
for the target, so do not automatically translate every `-c` value.
Windows arguments are passed through by WSL without path conversion, as described
in [Microsoft's path guidance](https://learn.microsoft.com/en-us/windows/wsl/filesystems#run-windows-tools-from-linux).

If the wizard cannot use your terminal, open the extracted folder in Windows
PowerShell and launch it there. If WSL reports an executable-format error, check
that Windows interoperability is enabled; installing the Linux .NET SDK will
not provide the Windows .NET Framework runtime. PowerShell completion belongs in
PowerShell; its completion script does not enable Bash or Zsh completion.

## Experimental Wine container

**Read before using `-t`:** The container runs local self-tests inside Wine.
PSObject generation works, but PSObject `-t` needs Windows PowerShell
Management Infrastructure components absent from this image and does not
complete here. Other self-tests may fail or produce no observable effect for
similar runtime reasons. This does not establish whether the payload works on
a Windows target. The CLI prints a notice to stderr for `-t` and `--testclr2`
in this image; stdout remains reserved for payload output. Use a Windows
machine or VM when you need a Windows local effect check.

New [release ZIPs](getting-started.md#installation) and
[CI build ZIPs](getting-started.md#development-builds-optional) made from this
source include `Dockerfile` and `DOCKER.md`. For the newest branch build,
download the `ysonet-<commit>` artifact from a successful [CI Build run](https://github.com/irsdl/ysonet/actions/workflows/build.yml) (GitHub
sign-in required), extract the downloaded artifact, then extract its
`ysonet-ci.zip` into a clean directory. For a published version, extract the
release ZIP directly into a clean directory. From the directory containing
`ysonet.exe` and `Dockerfile`, run:

```sh
docker build -t ysonet-wine:local .
docker run --rm --network none ysonet-wine:local --list gadgets
```

The image uses the exact executable in the ZIP. On every branch push, the CI
Build workflow also builds and smoke-tests an image from its packaged Release
ZIP. To save a payload on the host, make an output directory and mount it:

```sh
mkdir -p output
docker run --rm --network none \
  --mount "type=bind,source=$(pwd)/output,target=/out" \
  ysonet-wine:local -g ObjectDataProvider -f Json.Net \
  -c 'echo example' -o raw --outputpath /out/payload.json
```

The example leaves `output/payload.json` on the host. Use `--network none` for
commands that need no network access; omit it for a task that does.
The image is Linux/amd64, roughly 6.9 GB installed; ARM hosts need emulation.
Do not build from the repository root. The ZIP's `DOCKER.md` explains file output
and the image's limits.

The current source generated all 212 Windows-successful gadget/formatter
combinations in one 17-formatter sample on the pinned Wine base. The published
v2026.9.2 release missed four PSObject combinations; the current source fixes
their generator-side assembly load without adding a DLL to the image. This
measures generation, not every payload's effect on a target. The container
remains experimental. A prebuilt public image needs a redistribution review
of its Microsoft .NET Framework base.

## Limits and validation

The WSL path was checked with the v2026.9.1 Windows release: listing, module help,
file generation, and wizard startup/quit. No payload was executed. A Linux/macOS
VM session and Windows on ARM were not tested for this guide.

A local test (`-t`) runs in Windows, including when launched from WSL. Its files,
processes, and network effects belong to that Windows environment. Success there
does not establish compatibility with a different target.

The upstream project's Mono/Nix instructions are not a compatibility guarantee
for YSoNet. Native portable generation would need its own validation, particularly
for Windows UI libraries, plugins, and runtime-specific behavior.
