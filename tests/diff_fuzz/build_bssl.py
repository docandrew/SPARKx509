#!/usr/bin/env python3
"""Build libbssl_crypto.a and libbssl_pki.a from BoringSSL's gen/sources.json."""
import concurrent.futures
import json
import os
import subprocess
import sys
from pathlib import Path

BSSL_DIR = Path(os.environ.get(
    "BORINGSSL_DIR",
    "/home/doc/git/sparktls/tests/bogo/_cache/boringssl",
))
OUT_DIR = Path(__file__).resolve().parent / "obj" / "bssl"
OUT_DIR.mkdir(parents=True, exist_ok=True)

CXX = os.environ.get("CXX", "g++")
AR = os.environ.get("AR", "ar")

COMMON_FLAGS = [
    "-std=c++17",
    "-O2",
    "-fno-exceptions",
    "-fno-rtti",
    "-DBORINGSSL_IMPLEMENTATION",
    "-DBORINGSSL_NO_ASM",
    "-DOPENSSL_NO_ASM",
    f"-I{BSSL_DIR / 'include'}",
    f"-I{BSSL_DIR}",
    "-Wno-unused-parameter",
    "-Wno-deprecated-declarations",
]

sources = json.loads((BSSL_DIR / "gen" / "sources.json").read_text())


def compile_one(rel: str) -> Path:
    src = BSSL_DIR / rel
    obj = OUT_DIR / (rel.replace("/", "__") + ".o")
    if obj.exists() and obj.stat().st_mtime >= src.stat().st_mtime:
        return obj
    cmd = [CXX, *COMMON_FLAGS, "-c", str(src), "-o", str(obj)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Failed compiling {rel}:\n{res.stderr}\n{res.stdout}")
    return obj


def build_lib(name: str, rel_srcs: list[str]) -> None:
    lib = OUT_DIR / f"lib{name}.a"
    objs: list[Path] = []
    workers = os.cpu_count() or 4
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(compile_one, s): s for s in rel_srcs}
        for fut in concurrent.futures.as_completed(futs):
            objs.append(fut.result())
    objs.sort()
    if lib.exists():
        lib.unlink()
    subprocess.run([AR, "rcs", str(lib), *[str(o) for o in objs]], check=True)
    print(f"Built {lib} ({len(objs)} objects)")


def main() -> int:
    crypto_srcs = list(sources["bcm"]["srcs"]) + list(sources["crypto"]["srcs"])
    pki_srcs = list(sources["pki"]["srcs"])
    build_lib("bssl_crypto", crypto_srcs)
    build_lib("bssl_pki", pki_srcs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
