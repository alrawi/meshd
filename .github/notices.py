#!/usr/bin/env python3
"""The third-party notices of one release archive, on stdout.

    python3 .github/notices.py TARGET

Every crate that is linked into the program for TARGET (by `cargo metadata`),
with the licence files its package ships, BoringSSL's among them, and the
notice of the C library of the Linux builds. A crate without a licence, or a
build without BoringSSL's, is an error.
"""
import json
import os
import subprocess
import sys

MUSL = """musl libc (statically linked into the Linux builds), MIT licence

Copyright (c) 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


# A package that ships no licence text, and the one of the same author and
# licence whose text stands for it. Any other such package is an error.
NO_TEXT = {"alloc-stdlib": "alloc-no-stdlib"}


def licence_files(root):
    found = []
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in ("target", "fuzz", "tests"))
        for f in sorted(files):
            if f.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")):
                found.append(os.path.join(base, f))
    return found


def main():
    target = sys.argv[1]
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked",
         "--filter-platform", target]))
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]
    linked, todo = set(), [root]
    while todo:
        for dep in nodes[todo.pop()]["deps"]:
            # normal dependencies only: build and test tools are not shipped
            if any(k["kind"] is None for k in dep["dep_kinds"]) and dep["pkg"] not in linked:
                linked.add(dep["pkg"])
                todo.append(dep["pkg"])

    print(f"Third-party software in meshd for {target}\n")
    print("Rust standard library (rust-lang/rust): MIT OR Apache-2.0")
    texts, boringssl = {}, False
    linked = sorted((packages[i] for i in linked), key=lambda p: (p["name"], p["version"]))
    missing = []
    for p in linked:
        where = os.path.dirname(p["manifest_path"])
        licence = p.get("license") or p.get("license_file")
        if not licence:
            sys.exit(f"{p['name']} {p['version']} names no licence")
        print(f"{p['name']} {p['version']}: {licence}")
        found = licence_files(where)
        if not found:
            stand_in = next((q for q in linked if q["name"] == NO_TEXT.get(p["name"])), None)
            if stand_in:
                where = os.path.dirname(stand_in["manifest_path"])
                found = licence_files(where)
                print(f"  (ships no licence text; that of {stand_in['name']} is below)")
            if not found:
                missing.append(f"{p['name']} {p['version']}")
        for path in found:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read().strip()
            shown = f"{p['name']} {p['version']}: {os.path.relpath(path, where)}"
            boringssl |= os.path.relpath(path, where) == os.path.join("deps", "boringssl", "LICENSE")
            texts.setdefault(text, []).append(shown)
    if missing:
        sys.exit("no licence text for: " + ", ".join(missing))
    if not boringssl:
        sys.exit("BoringSSL's licence was not found")
    for text, of in texts.items():
        print("\n" + "=" * 78)
        print("\n".join(of))
        print("-" * 78)
        print(text)
    if "linux" in target:
        print("\n" + "=" * 78)
        print(MUSL)


if __name__ == "__main__":
    main()
