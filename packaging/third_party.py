#!/usr/bin/env python3
"""Write THIRD_PARTY.md on stdout: the crates linked into meshd, on any of
the released targets, with their licences, and BoringSSL.

    python3 packaging/third_party.py > THIRD_PARTY.md
"""
import json
import os
import subprocess

TARGETS = [
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
]

HEAD = """# Third-party software in meshd

Made by `python3 packaging/third_party.py > THIRD_PARTY.md`; CI checks that it
is current. The full licence texts are in `THIRD-PARTY-NOTICES.txt` of every
release archive.

| Software | Version | Licence |
| --- | --- | --- |"""


def linked(target):
    """The packages that are linked into the program for `target`."""
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked",
         "--filter-platform", target]))
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    seen, todo = set(), [meta["resolve"]["root"]]
    while todo:
        for dep in nodes[todo.pop()]["deps"]:
            # normal dependencies only, and no macros: neither is shipped
            if any(k["kind"] is None for k in dep["dep_kinds"]) and dep["pkg"] not in seen:
                if any("proc-macro" in t["kind"] for t in packages[dep["pkg"]]["targets"]):
                    continue
                seen.add(dep["pkg"])
                todo.append(dep["pkg"])
    return [packages[i] for i in seen]


def main():
    found = {}
    for target in TARGETS:
        for p in linked(target):
            found[(p["name"], p["version"])] = p
    print(HEAD)
    for (name, version), p in sorted(found.items()):
        print(f"| {name} | {version} | {p.get('license') or p['license_file']} |")
    ssl = found[next(k for k in found if k[0] == "boring-sys")]
    text = os.path.join(os.path.dirname(ssl["manifest_path"]), "deps", "boringssl", "LICENSE")
    with open(text, encoding="utf-8") as f:
        if "Apache License" not in f.readline() + f.readline():
            raise SystemExit("BoringSSL's licence has changed: look at it and update this script")
    print(f"| BoringSSL (built by boring-sys {ssl['version']}) | | "
          "Apache-2.0, parts under BSD-style licences |")
    print("| Rust standard library | | MIT OR Apache-2.0 |")
    print("| musl libc (Linux builds) | | MIT |")


if __name__ == "__main__":
    main()
