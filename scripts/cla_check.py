#!/usr/bin/env python3
"""Check that a pull request's description carries the contributor agreement line.

Reads BODY, AUTHOR and ASSOCIATION from the environment, as the workflow sets them.
Exits 0 when the author has agreed or does not need to, 1 otherwise.
"""
import os
import re
import sys

LINE = "I have read and agree to the Kronborg Contributor License Agreement, version 1.0"
BOTS = {"dependabot[bot]"}


def agreed(body: str) -> bool:
    want = " ".join(LINE.lower().split())
    for raw in (body or "").splitlines():
        text = " ".join(raw.lower().split())
        if want not in text:
            continue
        # An unticked box is not an agreement. A ticked box or a plain line is.
        if re.match(r"^[-*+] \[ \]", text):
            continue
        return True
    return False


def main() -> int:
    author = os.environ.get("AUTHOR", "")
    if os.environ.get("ASSOCIATION", "") == "OWNER":
        print(f"{author} maintains the project. Nothing to sign.")
        return 0
    if author in BOTS:
        print(f"{author} is an automated account. Nothing to sign.")
        return 0
    if agreed(os.environ.get("BODY", "")):
        print(f"{author} agreed to the contributor agreement, version 1.0.")
        return 0
    print("This pull request does not carry the contributor agreement yet.")
    print("Tick the last box in the pull request form, or add this line to the description:")
    print(f"\n    {LINE}.\n")
    print("CLA.md has the text of the agreement, and LICENSING.md says why it exists.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
