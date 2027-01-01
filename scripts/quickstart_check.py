#!/usr/bin/env python3
"""Checks that the commands in the README's quick start run with the tools of this machine.

    scripts/quickstart_check.py

CI runs it on Linux and on macOS, where grep, sed and bash are older or different programs. It does not need
Docker: it runs the lines around `git clone` and `docker compose`, and it checks that the options the README
passes to scripts/demo.py and scripts/demo_agent.py exist. It also looks through the commands in the other documents for options that
only the GNU tools of Linux have.

Uses only the standard library.
"""

import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCUMENTS = ["README.md", "CONTRIBUTING.md", *sorted(str(p.relative_to(ROOT)) for p in ROOT.glob("docs/*.md")),
             *sorted(str(p.relative_to(ROOT)) for p in ROOT.glob("examples/*/README.md"))]

# What a person on macOS does not have, or has with other options.
LINUX_ONLY = [
    (r"\bgrep\s+(-\w+\s+)*-\w*P", "grep -P is not in the grep of macOS; use sed"),
    (r"\bsed\s+(-\w+\s+)*-i\b", "sed -i takes an argument on macOS; write to a new file"),
    (r"\bsha256sum\b", "macOS has shasum -a 256, not sha256sum"),
    (r"\bmd5sum\b", "macOS has md5, not md5sum"),
    (r"\bbase64\s+-w", "base64 -w is not in the base64 of macOS"),
    (r"\bdate\s+(-\w+\s+)*-d\b", "date -d is not in the date of macOS"),
    (r"\breadlink\s+-f\b", "readlink -f is not in older versions of macOS"),
    (r"\bxargs\s+(-\w+\s+)*-r\b", "xargs -r is not in the xargs of macOS"),
    (r"(^|[|;&(]\s*)timeout\s+\d", "macOS has no timeout command"),
    (r"\bstat\s+-c\b", "stat -c is not in the stat of macOS"),
    (r"\bnproc\b", "macOS has no nproc"),
    (r"\$\{\w+(,,|\^\^)\}", "this needs bash 4, and macOS ships bash 3.2"),
]

failures = []


def check(name, ok, detail=""):
    print(("ok    " if ok else "FAIL  ") + name + (f": {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def blocks(text, languages=("bash", "sh", "console")):
    """The fenced code blocks of a Markdown text, as lists of lines."""
    found, current = [], None
    for line in text.splitlines():
        fence = re.match(r"^```(\w*)\s*$", line)
        if fence and current is None:
            current = [] if fence.group(1) in languages else False
        elif fence:
            if current:
                found.append(current)
            current = None
        elif current is not None and current is not False:
            current.append(line)
    return found


def run(script, cwd):
    return subprocess.run(["bash", "-c", script], cwd=cwd, capture_output=True, text=True, timeout=60)


# 1. No command in the documents needs the GNU tools.
for document in DOCUMENTS:
    hits = []
    for block in blocks((ROOT / document).read_text()):
        for line in block:
            for pattern, why in LINUX_ONLY:
                if re.search(pattern, line):
                    hits.append(f"{line.strip()!r} ({why})")
    check(f"{document}: no command needs a tool that only Linux has", not hits, "; ".join(hits))

# 2. The quick start itself.
readme = (ROOT / "README.md").read_text()
section = re.search(r"^## Quick start\n(.*?)^## ", readme, re.S | re.M)
check("the README has a quick start", bool(section))
steps = blocks(section.group(1), languages=("bash",)) if section else []
check("the quick start has a block that starts the gateway and one that fills it", len(steps) >= 2, f"{len(steps)} blocks")
if len(steps) >= 2:
    start, fill = steps[0], "\n".join(steps[1])
    needs_docker = [line for line in start if re.match(r"\s*(git clone|docker compose)\b", line)]
    check("the first block clones the repository and starts Compose", len(needs_docker) == 2, repr(needs_docker))
    rest = "\n".join(line for line in start if line not in needs_docker)

    with tempfile.TemporaryDirectory() as work:
        done = run("set -eu\n" + rest, work)
        env = pathlib.Path(work, ".env")
        check("the lines that write .env run", done.returncode == 0 and env.exists(), done.stderr.strip())
        values = dict(line.split("=", 1) for line in env.read_text().splitlines() if "=" in line) if env.exists() else {}
        check(".env has a database password", re.fullmatch(r"[0-9a-f]{48}", values.get("POSTGRES_PASSWORD", "")) is not None)
        check(".env has a master key of 32 bytes", re.fullmatch(r"[A-Za-z0-9+/]{43}=", values.get("KRONBORG_MASTER_KEY", "")) is not None)
        token = values.get("KRONBORG_BOOTSTRAP_TOKEN", "")
        check(".env has a bootstrap token", re.fullmatch(r"kbo_[0-9a-f]{48}", token) is not None)

        # The second block reads the token back out of .env. That is the line that broke on macOS.
        read = re.search(r'--token\s+"(\$\(.*?\))"', fill)
        check("the second block reads the token from .env", bool(read))
        if read:
            got = run(f'printf %s "{read.group(1)}"', work)
            check("reading the token from .env gives the token", got.returncode == 0 and got.stdout == token and token != "",
                  got.stderr.strip() or f"got {got.stdout!r}")

    # 3. The options the README passes exist in the script, under the Python of this machine.
    helped = subprocess.run([sys.executable, str(ROOT / "scripts/demo.py"), "--help"], capture_output=True, text=True, timeout=60)
    check("scripts/demo.py starts under this Python", helped.returncode == 0, helped.stderr.strip()[-300:])
    used = sorted(set(re.findall(r"(--[a-z][a-z-]*)", fill.split("scripts/demo.py", 1)[-1])))
    missing = [option for option in used if option not in helped.stdout]
    check(f"scripts/demo.py has the options the README uses ({' '.join(used)})", bool(used) and not missing, f"missing {missing}")

    # 4. The line that starts the demo agent: its options exist, and its key is the one the block before it kept.
    agent = next(("\n".join(b) for b in steps[2:] if any("scripts/demo_agent.py" in line for line in b)), None)
    check("the quick start runs the demo agent", agent is not None)
    if agent:
        helped = subprocess.run([sys.executable, str(ROOT / "scripts/demo_agent.py"), "--help"], capture_output=True, text=True, timeout=60)
        check("scripts/demo_agent.py starts under this Python", helped.returncode == 0, helped.stderr.strip()[-300:])
        used = sorted(set(re.findall(r"(--[a-z][a-z-]*)", agent.split("scripts/demo_agent.py", 1)[-1])))
        missing = [option for option in used if option not in helped.stdout]
        check(f"scripts/demo_agent.py has the options the README uses ({' '.join(used)})", bool(used) and not missing, f"missing {missing}")
        check("the agent gets the key that the block before it kept", '--key "$key"' in agent and re.search(r"^key=\$\(scripts/demo\.py ", fill, re.M) is not None)

print()
if failures:
    print(f"{len(failures)} of the checks failed.")
    sys.exit(1)
print("The quick start's commands run on this machine.")
