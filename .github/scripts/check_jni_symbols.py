#!/usr/bin/env python3
"""Assert that every `native` method in RustNative.java has a matching exported symbol.

A JNI name mismatch is the failure mode that a Rust-side test suite cannot see and a
device sees immediately: `RustNative.pqGenerateSeed()` throws UnsatisfiedLinkError the
moment the engine is used, because the Java declaration and the
`Java_org_amnezia_awg_RustNative_pqGenerateSeed` export drifted apart. Building the
host cdylib and comparing names is seconds, so CI can do it on every change.

Usage:
    cargo build --release --manifest-path tunnel/rust/Cargo.toml
    python3 .github/scripts/check_jni_symbols.py \
        tunnel/src/main/java/org/amnezia/awg/RustNative.java \
        tunnel/rust/target/release/libawg_rust.so

Exits non-zero when a declared native method has no exported symbol. Exported symbols
with no Java declaration are reported as warnings, because they are legitimately
possible (an entry point reserved for a future release) but usually mean a method was
deleted from Java and forgotten in Rust.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

CLASS = "org.amnezia.awg.RustNative"
# `public static native byte[] pqGenerateSeed();` / `static native int awgTurnOn(...)`.
NATIVE = re.compile(
    r"^\s*(?:@\w+\s+)*(?:public\s+|protected\s+|private\s+)?static\s+native\s+"
    r"[\w.$]+(?:\s*<[^>]*>)?(?:\s*\[\s*\])*"
    r"\s+(?P<name>\w+)\s*\(",
    re.MULTILINE,
)


def declared(java_path: pathlib.Path) -> list[str]:
    source = java_path.read_text(encoding="utf-8")
    # Strip comments so a documented example is not read as a declaration.
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    source = re.sub(r"//[^\n]*", "", source)
    return [match.group("name") for match in NATIVE.finditer(source)]


def exported(library_path: pathlib.Path) -> set[str]:
    try:
        output = subprocess.run(
            ["nm", "--defined-only", "-D", str(library_path)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        # musl/Android builds and stripped binaries: `objdump -T` still lists the
        # dynamic symbol table.
        output = subprocess.run(
            ["objdump", "-T", str(library_path)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    prefix = f"Java_{CLASS.replace('.', '_')}_"
    names = set()
    for line in output.splitlines():
        for token in line.split():
            if token.startswith(prefix) or f".{prefix}" in token:
                names.add(token.split(".")[-1].rsplit(".", 1)[0])
    return {name for name in names if name.startswith(prefix)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("java", type=pathlib.Path)
    parser.add_argument("library", type=pathlib.Path)
    args = parser.parse_args()

    if not args.java.exists():
        print(f"::error title=JNI symbols::missing {args.java}", file=sys.stderr)
        return 2
    if not args.library.exists():
        print(
            f"::error title=JNI symbols::missing {args.library}; build the host cdylib "
            "first (`cargo build --release --manifest-path tunnel/rust/Cargo.toml`)",
            file=sys.stderr,
        )
        return 2

    # JNI overloads are encoded as `name__3java_lang_String`; this project has no
    # overloads, so a plain name comparison is the right check.
    expected = {
        f"Java_{CLASS.replace('.', '_')}_{name}" for name in declared(args.java)
    }
    present = exported(args.library)

    missing = sorted(expected - present)
    extra = sorted(present - expected)
    print(f"declared native methods : {len(expected)}")
    print(f"exported JNI symbols    : {len(present)}")
    for name in extra:
        print(f"::warning title=JNI symbols::{name} is exported but not declared in Java")
    if missing:
        for name in missing:
            print(f"::error title=JNI symbols::{name} is declared native but not exported")
        print(
            "::error title=JNI symbols::RustNative would throw UnsatisfiedLinkError "
            "at runtime for the names above",
        )
        return 1
    print(f"::notice title=JNI symbols::all {len(expected)} native methods resolve")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
