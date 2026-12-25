#!/usr/bin/env python3
"""Tool Definition Digest 0.1: a second implementation, written from the specification.

It shares no code with the gateway. Both must agree on every test vector.

    python3 standards/reference/digest.py standards/vectors/digests.json standards/vectors/numbers.json
"""
import hashlib
import json
import struct
import sys

META_KEY = "io.github.itguruhaseeb/digest"


def number(x):
    """RFC 8785 section 3.2.2.3: a double the way ECMAScript writes it."""
    x = float(x)
    if x == 0:
        return "0"
    sign, x = ("-" if x < 0 else ""), abs(x)
    # repr() gives the shortest digits that read back as x, which is what ECMAScript asks for.
    mantissa, _, exponent = repr(x).partition("e")
    whole, _, fraction = mantissa.partition(".")
    if fraction == "0":
        fraction = ""
    digits = (whole + fraction).lstrip("0")
    point = len(whole) + int(exponent or 0) if whole != "0" else -(len(fraction) - len(fraction.lstrip("0"))) + int(exponent or 0)
    digits = digits.rstrip("0") or "0"
    k, n = len(digits), point
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * -n + digits
    e = n - 1
    return sign + digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e > 0 else "-") + str(abs(e))


def string(s):
    """JSON.stringify escaping: short escapes, \\u00xx for other controls, everything else as is."""
    short = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return '"' + "".join(short.get(c) or (f"\\u{ord(c):04x}" if ord(c) < 0x20 else c) for c in s) + '"'


def canonical(v):
    """RFC 8785: the canonical form of a JSON value."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return number(v)
    if isinstance(v, str):
        return string(v)
    if isinstance(v, list):
        return "[" + ",".join(canonical(x) for x in v) + "]"
    # Members sort by the UTF-16 code units of their names.
    keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
    return "{" + ",".join(string(k) + ":" + canonical(v[k]) for k in keys) + "}"


def digest(definition):
    """Section 4: the digest of a tool definition as it appears in tools/list."""
    d = dict(definition)
    if isinstance(d.get("_meta"), dict):
        meta = {k: v for k, v in d["_meta"].items() if k != META_KEY}
        if meta:
            d["_meta"] = meta
        else:
            del d["_meta"]
    return "sha256:" + hashlib.sha256(canonical(d).encode("utf-8")).hexdigest()


def parse(text):
    """Section 3.1: JSON text as I-JSON. A repeated member name or half a surrogate pair is an error."""
    def members(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f'the member "{k}" appears twice in one object')
            out[k] = v
        return out
    value = json.loads(text, object_pairs_hook=members)
    canonical(value).encode("utf-8")  # raises on half a surrogate pair
    return value


def run(digests, numbers):
    failed = 0
    doc = json.load(open(digests, encoding="utf-8"))
    for v in doc["vectors"]:
        got = (canonical(v["definition"]) if "canonical" in v else None, digest(v["definition"]))
        want = (v.get("canonical"), v["digest"])
        if got != want:
            failed += 1
            print(f"FAIL {v['id']}\n  want {want}\n  got  {got}")
    print(f"{len(doc['vectors']) - failed} of {len(doc['vectors'])} digest vectors pass")
    refused = 0
    for v in doc["invalid"]:
        try:
            digest(parse(v["text"]))
            failed += 1
            print(f"FAIL {v['id']}: accepted a text that has no digest")
        except ValueError:
            refused += 1
    print(f"{refused} of {len(doc['invalid'])} invalid texts refused")
    samples = json.load(open(numbers, encoding="utf-8"))["samples"]
    wrong = 0
    for bits, text in samples:
        got = number(struct.unpack(">d", bytes.fromhex(bits))[0])
        if got != text:
            wrong += 1
            if wrong <= 5:
                print(f"FAIL number {bits}: want {text}, got {got}")
    print(f"{len(samples) - wrong} of {len(samples)} number samples pass")
    return failed + wrong


if __name__ == "__main__":
    a = sys.argv[1] if len(sys.argv) > 1 else "standards/vectors/digests.json"
    b = sys.argv[2] if len(sys.argv) > 2 else "standards/vectors/numbers.json"
    sys.exit(1 if run(a, b) else 0)
