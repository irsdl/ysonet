"""Offline smoke checks for a locally built Wine image."""

import argparse
import base64
from pathlib import Path
import subprocess
import sys
import tempfile


def invoke(image, args, *, output_dir=None, require_stdout=True):
    command = ["docker", "run", "--rm", "--pull=never", "--network=none"]
    if output_dir is not None:
        command += ["--mount", "type=bind,source=" + str(output_dir) + ",target=/out"]
    command += [image, *args]
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=90,
        check=False,
    )
    if result.returncode != 0 or (require_stdout and not result.stdout):
        raise RuntimeError(
            "image command failed: " + " ".join(args) + "\n"
            + result.stderr.decode("utf-8", "replace")[-1500:]
        )
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="locally built Wine image tag")
    args = parser.parse_args()

    for listing in ("gadgets", "plugins", "formatters"):
        invoke(args.image, ["--list", listing])
        print("PASS list", listing)

    for formatter in (
        "BinaryFormatter", "LosFormatter", "NetDataContractSerializer", "SoapFormatter"
    ):
        encoded = invoke(args.image, [
            "-g", "PSObject", "-f", formatter,
            "-c", "echo ysonet-container-probe", "-o", "base64",
        ])
        payload = base64.b64decode(encoded, validate=True)
        if len(payload) < 100:
            raise RuntimeError("PSObject " + formatter + " returned a short payload")
        print("PASS PSObject", formatter, len(payload), "bytes")

    for gadget in (
        "TypeConfuseDelegate",
        "TypeConfuseDelegateFSharp",
        "TypeConfuseDelegateHashtable",
    ):
        encoded = invoke(args.image, [
            "-g", gadget, "-f", "BinaryFormatter",
            "-c", "echo ysonet-container-probe", "-o", "base64",
        ])
        if len(base64.b64decode(encoded, validate=True)) < 100:
            raise RuntimeError(gadget + " returned a short payload")
        print("PASS", gadget, "BinaryFormatter")
    with tempfile.TemporaryDirectory() as directory:
        invoke(args.image, [
            "-g", "ObjectDataProvider", "-f", "Json.Net",
            "-c", "echo ysonet-container-probe", "-o", "raw",
            "--outputpath", "/out/payload.json",
        ], output_dir=directory, require_stdout=False)
        output = Path(directory) / "payload.json"
        if not output.is_file() or len(output.read_bytes()) < 100:
            raise RuntimeError("mounted output directory did not receive a payload")
        print("PASS mounted output file", output.stat().st_size, "bytes")
    print("Smoke checks passed; local effects and full formatter coverage need separate gates.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print("FAIL", error, file=sys.stderr)
        sys.exit(1)
