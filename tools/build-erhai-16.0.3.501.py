#!/usr/bin/env python3
"""Build the Erhai Recovery for OPD2413_16.0.3.501(CN01) on the host."""

import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "tools/erhai-16.0.3.501-sources.json"
TARGET = "aarch64-linux-android"
BUILD_VERSION = "0.6.1-erhai.1"
DISPLAY_VERSION = "0.6.1_Hinser"
IMAGE = f"skyward-v{DISPLAY_VERSION}-OP615EL1-OPD2413_16.0.3.501-CN01.img"


def sha256(path):
    with path.open("rb") as image:
        return hashlib.file_digest(image, "sha256").hexdigest()


def build(stock, ndk, output, log):
    def write(message):
        print(message, flush=True)
        log.write(message + "\n")
        log.flush()

    def run(*args, environment=None):
        command = [os.fspath(arg) for arg in args]
        write("$ " + shlex.join(command))
        with subprocess.Popen(
            command, cwd=ROOT, env=environment, text=True, encoding="utf-8",
            errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as process:
            for line in process.stdout:
                write(line.rstrip("\r\n"))
            if process.wait():
                raise subprocess.CalledProcessError(process.returncode, command)

    sources = json.loads(SOURCES.read_text(encoding="utf-8"))
    write("Firmware: " + sources["device"]["system"])
    write("Stock input: " + str(stock))
    stock_hash = sha256(stock)
    write("Stock SHA256: " + stock_hash)
    if stock_hash != sources["stock_recovery"]["sha256"]:
        raise ValueError("Stock Recovery does not match the reviewed 16.0.3.501 input")

    windows = os.name == "nt"
    prebuilt = "windows-x86_64" if windows else "linux-x86_64"
    suffix = ".exe" if windows else ""
    ndk_bin = ndk / "toolchains/llvm/prebuilt" / prebuilt / "bin"
    clang = ndk_bin / ("clang" + suffix)
    ar = ndk_bin / ("llvm-ar" + suffix)
    for executable in (clang, ar):
        if not executable.is_file():
            raise FileNotFoundError(executable)
    if not shutil.which("lz4"):
        raise FileNotFoundError("lz4 was not found on PATH")

    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    flags = "-C link-arg=--target=aarch64-linux-android35 -C link-arg=-Wl,-z,max-page-size=16384"
    env.update({
        "ANDROID_NDK_ROOT": str(ndk),
        "CARGO_TERM_COLOR": "never",
        "CC_aarch64_linux_android": str(clang),
        "AR_aarch64_linux_android": str(ar),
        "CFLAGS_aarch64_linux_android": "--target=aarch64-linux-android35",
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER": str(clang),
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS": flags,
        "SKYWARD_BUILD_VERSION": BUILD_VERSION,
        "SKYWARD_DISPLAY_VERSION": DISPLAY_VERSION,
    })
    target = ROOT / "target"
    static_target = target / "system-init"
    binary = target / TARGET / "release/skyward"
    system_init = static_target / TARGET / "release/system-init"
    packer = target / "release" / ("skyward-pack" + suffix)

    run("git", "rev-parse", "HEAD")
    run(env.get("RUSTC", "rustc"), "-vV", environment=env)
    run("cargo", "-V", environment=env)
    run(clang, "--version", environment=env)
    run("lz4", "--version", environment=env)
    cargo_build = ("cargo", "build", "--locked", "--release", "--target-dir")
    run(*cargo_build, target, "-p", "skyward-pack", environment=env)
    run(*cargo_build, target, "--target", TARGET, "-p", "skyward", environment=env)
    static_env = env | {
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS": flags + " -C target-feature=+crt-static",
    }
    run(*cargo_build, static_target, "--target", TARGET, "-p", "skyward-system-init",
        environment=static_env)

    with tempfile.TemporaryDirectory(prefix="build-", dir=output) as directory:
        staged = Path(directory)
        image = staged / IMAGE
        fonts = ROOT / "resources/fonts"
        font = staged / "MiSansVF.ttf.xz"
        with lzma.open(font, "wb", preset=9) as packed, (fonts / "MiSansVF.ttf").open("rb") as regular:
            shutil.copyfileobj(regular, packed)
        inputs = (
            "--stock", stock, "--binary", binary, "--system-init", system_init,
            "--config", ROOT / "devices/erhai.toml", "--font", font,
            "--mono", fonts / "KirkMono-Regular.ttf", "--mono-license", fonts / "KirkMono-OFL.txt",
        )
        run(packer, "recovery", *inputs, "--omit-oplus-ui", "--out", image)
        run(sys.executable, ROOT / "tools/verify-erhai-image.py", *inputs,
            "--sources", SOURCES, "--image", image)
        digest = sha256(image)
        sums = staged / "SHA256SUMS"
        sums.write_bytes(f"{digest}  {IMAGE}\n".encode("ascii"))
        image.replace(output / IMAGE)
        sums.replace(output / "SHA256SUMS")
        write("Verified output: " + str(output / IMAGE))
        write("Output SHA256: " + digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", required=True, type=Path)
    parser.add_argument("--ndk", default=os.environ.get("ANDROID_NDK_ROOT"), type=Path)
    parser.add_argument("--out", default=ROOT / "out/erhai-16.0.3.501", type=Path)
    args = parser.parse_args()
    if args.ndk is None:
        parser.error("set --ndk or ANDROID_NDK_ROOT")
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with (output / "build.log").open("w", encoding="utf-8") as log:
        try:
            build(args.stock.resolve(), args.ndk.resolve(), output, log)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            message = f"Build failed: {error}"
            print(message, file=sys.stderr)
            log.write(message + "\n")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
