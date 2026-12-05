#!/usr/bin/env python3
"""Build deterministic Windows release candidates on Linux amd64 (Python 3 + curl)."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
XRAY = "v26.11.9"
XRAY_REPO = "https://github.com/XTLS/Xray-core"
XRAY_COMMIT = "676eaf66f8f05d4d558ee7a74b4736623d3feeb9"
GO_TAG = "patched-1.27.3"
GO_REPO = "https://github.com/XTLS/go-win7"
GO_BASE = "https://github.com/golang/go/tree/2aae1000ea1d4b28923b96db28acf4e3b99d6aff"
XRAY_SOURCE = "https://codeload.github.com/XTLS/Xray-core/tar.gz"
XRAY_SOURCE_SHA = "adccbbb35f9efccae0884bfd46b9d439daee60aa543efa19e775799c74589bab"
GO_PATCH = "https://github.com/XTLS/go-win7/tree/1ca88374303662a73b209f1e7b0e72948ab5e8c1"
GO_ASSET = "go-for-win7-linux-amd64.zip"
GO_SHA = "b0a8a9f83b94409e41713b50218127843cf2dea2566333f980076abc6ebd47b9"
WINTUN_ASSET = "wintun-0.14.1.zip"
WINTUN_URL = f"https://www.wintun.net/builds/{WINTUN_ASSET}"
WINTUN_SHA = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
CORE_ASSETS = {
    "win7-64": "df87ef380c58d3e2286b4e49834f4b6a4819a8155ebf9124b4610b0d8148af7e",
    "win7-32": "48a8b160a0f45d21bd56aa81d74c2420758fa72abac75b4b6faf45767c5ef48f",
    "linux-64": "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
}
NOTICE = re.compile(r"^(licen[cs]e|copying|notice|copyright|patents)(?:[._-].*)?$", re.I)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def fetch(cache, url, asset, sha):
    path = cache / asset
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=cache) as tmp:
            subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "2",
                            "--max-time", "90", "--proto", "=https", "--proto-redir", "=https",
                            "-o", tmp.name, url], check=True)
            if digest(Path(tmp.name)) != sha:
                raise ValueError(f"incorrect digest for downloaded {asset}")
            shutil.copyfile(tmp.name, path)
    if digest(path) != sha:
        raise ValueError(f"incorrect digest for cached {asset}; remove it and rerun")
    return path


def core_zip(cache, arch):
    asset = f"Xray-{arch}.zip"
    return fetch(cache, f"{XRAY_REPO}/releases/download/{XRAY}/{asset}", asset, CORE_ASSETS[arch])


def command(go, *args, **env):
    settings = dict(os.environ, GOENV="off", GOWORK="off", GOTOOLCHAIN="local", GOFLAGS="",
                    GOROOT=str(Path(go).parent.parent), GOEXPERIMENT="",
                    GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org", GOPRIVATE="", GONOSUMDB="", **env)
    return subprocess.check_output([go, *args], cwd=ROOT, env=settings, text=True)


def lock_modules():
    with (ROOT / "xray-modules.tsv").open() as f:
        return dict((path, (version, sha, commit, origin))
                    for path, version, sha, commit, origin in [line.rstrip("\n").split("\t") for line in f][1:])


def json_stream(text):
    bits = json.JSONDecoder()
    while text := text.lstrip():
        item, end = bits.raw_decode(text)
        yield item
        text = text[end:]


def module_notices(go, lock, stage):
    modules = [f"{path}@{values[0]}" for path, values in lock.items()]
    seen = set()
    for module in json_stream(command(go, "mod", "download", "-json", *modules)):
        path = module["Path"]
        if (module["Version"], module["Sum"]) != lock[path][:2]:
            raise ValueError(f"module lock mismatch: {path}")
        seen.add(path)
        with zipfile.ZipFile(module["Zip"]) as archive:
            notices = 0
            for name in archive.namelist():
                file = PurePosixPath(name)
                if NOTICE.fullmatch(file.name):
                    if file.is_absolute() or ".." in file.parts or "\\" in name:
                        raise ValueError(f"invalid notice path for {path}")
                    out = stage / "licenses" / "modules" / name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(archive.read(name))
                    notices += 1
            if not notices:
                raise ValueError(f"no redistributable notices found for {path}")
    if seen != lock.keys():
        raise ValueError("incomplete license bundle")


def zip_tree(out, stage):
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(stage.rglob("*")):
            if p.is_file():
                entry = zipfile.ZipInfo(p.relative_to(stage).as_posix(), (2026, 1, 1, 0, 0, 0))
                entry.external_attr = (0o100644 << 16)
                entry.compress_type = zipfile.ZIP_DEFLATED
                with z.open(entry, "w") as dst, p.open("rb") as src:
                    shutil.copyfileobj(src, dst)


def build(cache, out):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("The pinned compiler is for Linux x86_64.")
    sdk = fetch(cache, f"{GO_REPO}/releases/download/{GO_TAG}/{GO_ASSET}", GO_ASSET, GO_SHA)
    source = fetch(cache, f"{XRAY_SOURCE}/{XRAY_COMMIT}", f"Xray-{XRAY_COMMIT}.tar.gz", XRAY_SOURCE_SHA)
    wintun = fetch(cache, WINTUN_URL, WINTUN_ASSET, WINTUN_SHA)
    lock = lock_modules()
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        go_dir = Path(tmp) / "toolchain"
        with zipfile.ZipFile(sdk) as archive:
            archive.extractall(go_dir)  # fixed, verified archive
        for p in [*(go_dir / "bin").iterdir(), *(go_dir / "pkg/tool/linux_amd64").iterdir()]:
            p.chmod(0o755)
        go = go_dir / "bin" / "go"
        if command(go, "version").strip() != "go version go1.27.3 linux/amd64":
            raise ValueError("unexpected toolchain")
        stage = Path(tmp) / "ZXray"
        (stage / "licenses").mkdir(parents=True)
        with tarfile.open(source, "r:gz") as t:
            # Xray includes a vendored connect-ip implementation, not a Go module.
            member = f"Xray-core-{XRAY_COMMIT}/transport/internet/masque/connectip/LICENSE"
            with t.extractfile(member) as f:
                (stage / "licenses" / "Xray-connectip.txt").write_bytes(f.read())
        module_notices(go, lock, stage)
        for src, dst in [(ROOT / "LICENSE", "ZXray.txt"), (go_dir / "LICENSE", "Go.txt"),
                         (go_dir / "PATENTS", "Go-PATENTS.txt")]:
            shutil.copyfile(src, stage / "licenses" / dst)
        for src, dst in [("README.md", "README.fa.txt"), ("راهنمای-رفع-خطا.fa.md", "Troubleshooting.fa.txt")]:
            data = (ROOT / src).read_text().replace("\n", "\r\n")
            (stage / dst).write_bytes(data.encode("utf-8-sig"))
        shutil.copyfile(ROOT / "cmd/zxray/defaults.json", stage / "defaults.json")
        shutil.copyfile(ROOT / "xray-modules.tsv", stage / "xray-modules.tsv")
        packages = []
        for arch, goarch, asset, machine in [("x64", "amd64", "win7-64", 0x8664), ("x86", "386", "win7-32", 0x14c)]:
            with zipfile.ZipFile(core_zip(cache, asset)) as z:
                (stage / "xray.exe").write_bytes(z.read("xray.exe"))
                (stage / "licenses" / "Xray.txt").write_bytes(z.read("LICENSE"))
            with zipfile.ZipFile(wintun) as z:
                driver_arch = "amd64" if goarch == "amd64" else "x86"
                (stage / "wintun.dll").write_bytes(z.read(f"wintun/bin/{driver_arch}/wintun.dll"))
                (stage / "licenses" / "Wintun.txt").write_bytes(z.read("wintun/LICENSE.txt"))
            command(go, "build", "-trimpath", "-buildvcs=false", "-ldflags=-H=windowsgui -s -w -buildid=",
                    "-o", str(stage / "ZXray.exe"), "./cmd/zxray",
                    GOOS="windows", GOARCH=goarch, GO386="sse2", GOAMD64="v1", CGO_ENABLED="0")
            for app in [stage / "ZXray.exe", stage / "xray.exe", stage / "wintun.dll"]:
                with app.open("rb") as f:
                    header = f.read(64)
                    f.seek(struct.unpack_from("<I", header, 60)[0])
                    if header[:2] != b"MZ" or f.read(4) != b"PE\0\0" or f.read(2) != struct.pack("<H", machine):
                        raise ValueError(f"incorrect machine type in {app.name}")
            info = command(go, "version", "-m", str(stage / "xray.exe"))
            deps = {f[1]: tuple(f[2:4]) for line in info.splitlines() if (f := line.split()) and f[0] == "dep"}
            if deps != {path: v[:2] for path, v in lock.items()}:
                raise ValueError(f"dependency lock does not match {asset}")
            (stage / "DEPENDENCIES.txt").write_text(
                f"Xray-core {XRAY} {XRAY_COMMIT}\nSource: {XRAY_REPO}/tree/{XRAY_COMMIT}\n"
                f"Upstream asset: Xray-{asset}.zip SHA-256 {CORE_ASSETS[asset]}\n"
                f"Signed Wintun 0.14.1: {WINTUN_URL} SHA-256 {WINTUN_SHA}\n"
                "Wintun source: https://git.zx2c4.com/wintun/tree/?h=0.14.1\n"
                f"Go 1.27.3 source: {GO_BASE}\nWin7 patch source used to build ZXray: {GO_PATCH}\n"
                f"Compiler archive {GO_ASSET} SHA-256 {GO_SHA}\n"
                "Core Go version observed in its build metadata: go1.27.3. Upstream CI used its then-current patched SDK.\n"
                "See xray-modules.tsv for exact module versions, checksums and source commits.\n",
                encoding="utf-8",
            )
            package = out / f"ZXray-Win7-{arch}-tun-candidate.zip"
            zip_tree(package, stage)
            packages.append(package)
            print(f"{package}: {digest(package)}")
        (out / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in packages), encoding="ascii")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache", type=Path, default=ROOT / ".cache")
    p.add_argument("--out", type=Path, default=ROOT / "dist")
    p.add_argument("--test-core", action="store_true", help="extract the pinned Linux Xray for integration tests only")
    args = p.parse_args()
    cache, out = args.cache.resolve(), args.out.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    if args.test_core:
        with zipfile.ZipFile(core_zip(cache, "linux-64")) as z:
            f = out / "xray-linux-amd64"
            f.write_bytes(z.read("xray"))
            f.chmod(0o755)
            print(f)
    else:
        build(cache, out)


if __name__ == "__main__":
    main()
