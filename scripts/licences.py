#!/usr/bin/env python3
"""Check that every dependency that ships with Kronborg has a permissive licence.

Kronborg is offered under the AGPL and under a commercial licence (LICENSING.md).
That only works while everything it is built from allows both. This script reads
the Rust dependency tree and the console's runtime packages and fails on any
licence that is not on the list below.

    python3 scripts/licences.py
"""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

ALLOWED = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CC0-1.0", "CDLA-Permissive-2.0", "ISC",
    "MIT", "MIT-0", "Unicode-3.0", "Unicode-DFS-2016", "Unlicense", "Zlib",
}


def allowed(expression: str) -> bool:
    """Evaluate an SPDX expression: OR needs one side, AND needs both, WITH keeps the licence it modifies."""
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+", expression.replace("/", " OR "))
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def atom() -> bool:
        if peek() is None:
            raise ValueError("ends early")
        token = take()
        if token == "(":
            value = either()
            if peek() != ")":
                raise ValueError("unbalanced")
            take()
            return value
        if token in (")", "AND", "OR", "WITH"):
            raise ValueError(f"unexpected {token}")
        if peek() == "WITH":
            take()
            take()
        return token in ALLOWED

    def both() -> bool:
        value = atom()
        while peek() == "AND":
            take()
            value = atom() and value
        return value

    def either() -> bool:
        value = both()
        while peek() == "OR":
            take()
            value = both() or value
        return value

    try:
        value = either()
    except (ValueError, IndexError):
        return False
    return value and position == len(tokens)


def rust():
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout
    data = json.loads(out)
    ours = set(data["workspace_members"])
    for package in data["packages"]:
        if package["id"] not in ours:
            yield f"{package['name']} {package['version']}", package.get("license") or ""


def console():
    lock = json.loads((ROOT / "console" / "package-lock.json").read_text())
    for path, package in lock.get("packages", {}).items():
        # Development packages build the console and are not part of it.
        if path and not package.get("dev"):
            yield f"{path.removeprefix('node_modules/')} {package.get('version', '')}", str(package.get("license") or "")


def main() -> int:
    bad = []
    count = 0
    for source in (rust, console):
        for name, licence in source():
            count += 1
            if not allowed(licence):
                bad.append((name, licence or "no licence stated"))
    if bad:
        print(f"{len(bad)} of {count} dependencies have a licence that is not on the list in scripts/licences.py:")
        for name, licence in sorted(bad):
            print(f"  {name}: {licence}")
        print("Kronborg has a commercial licence beside the AGPL, so it can only depend on permissive code. See LICENSING.md.")
        return 1
    print(f"{count} of {count} dependencies have a permissive licence")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        cases = {
            "MIT": True, "MIT OR Apache-2.0": True, "Apache-2.0/MIT": True, "GPL-3.0-only": False,
            "MIT OR GPL-3.0-only": True, "MIT AND GPL-3.0-only": False, "(MIT OR Apache-2.0) AND Unicode-3.0": True,
            "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT": True, "MIT OR Apache-2.0 OR LGPL-2.1-or-later": True,
            "LGPL-2.1-or-later": False, "MPL-2.0": False, "": False, "MIT AND": False, "(MIT": False,
            "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)": True,
            "AGPL-3.0-only AND MIT": False, "GPL-2.0-only WITH Classpath-exception-2.0": False,
        }
        wrong = [expression for expression, want in cases.items() if allowed(expression) != want]
        print(f"{len(cases) - len(wrong)} of {len(cases)} cases pass", *wrong, sep="\n  " if wrong else "")
        sys.exit(1 if wrong else 0)
    sys.exit(main())
