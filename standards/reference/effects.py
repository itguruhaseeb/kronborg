#!/usr/bin/env python3
"""Operation Effects 0.1: a second implementation, written from the specification.

It shares no code with the gateway's compiler. Both must agree on every test vector.

    python3 standards/reference/effects.py standards/vectors/effects.json
"""
import json
import re
import sys

STATES = ("none", "add", "change", "remove")
EXTERNAL = ("access", "execution", "message", "payment", "physical", "publication")
SAFE = ("GET", "HEAD", "OPTIONS", "TRACE", "QUERY")
IDEMPOTENT = SAFE + ("PUT", "DELETE")
DURATION = re.compile(r"^P(?=\d|T\d)(\d+Y)?(\d+M)?(\d+W)?(\d+D)?(T(?=\d)(\d+H)?(\d+M)?(\d+S)?)?$")
ORDER = ("read", "reversible", "compensable", "irreversible")


class Invalid(ValueError):
    """The declaration is not valid, so it counts as absent."""


def _members(obj, allowed, where):
    for key in obj:
        if key not in allowed and not key.startswith("x-"):
            raise Invalid(f'unknown member "{key}" in {where}')


def normalize(declaration, method):
    """Section 4: the normal form of a declaration, or Invalid."""
    method = method.upper()
    if isinstance(declaration, str):
        declaration = {"state": declaration}
    if not isinstance(declaration, dict):
        raise Invalid("the value must be a string or an object")
    _members(declaration, ("state", "idempotent", "undo", "external", "scope", "preview", "description"), "x-effect")
    state = declaration.get("state")
    if state not in STATES:
        raise Invalid('"state" must be none, add, change or remove')
    if not isinstance(declaration.get("description", ""), str):
        raise Invalid('"description" must be a string')

    external = declaration.get("external", [])
    if not isinstance(external, list) or not all(isinstance(e, str) for e in external):
        raise Invalid('"external" must be a list of strings')
    for e in external:
        if e not in EXTERNAL and not (e.startswith("x-") and len(e) > 2):
            raise Invalid(f'"{e}" is not a registered external effect')
    external = sorted(set(external))

    scope = declaration.get("scope", "one")
    if scope not in ("one", "many", "all"):
        raise Invalid('"scope" must be one, many or all')

    nothing = state == "none" and not external
    idempotent = declaration.get("idempotent")
    if idempotent is None:
        idempotent = nothing or method in IDEMPOTENT
    elif not isinstance(idempotent, bool):
        raise Invalid('"idempotent" must be true or false')
    elif nothing and not idempotent:
        raise Invalid("an operation that changes nothing is idempotent")

    normal = {"state": state, "idempotent": idempotent, "external": external, "scope": scope}

    if "undo" in declaration:
        undo = declaration["undo"]
        if not isinstance(undo, dict):
            raise Invalid('"undo" must be an object')
        if nothing:
            raise Invalid("there is nothing to undo")
        _members(undo, ("by", "operationId", "within"), "undo")
        if undo.get("by") not in ("restore", "compensate"):
            raise Invalid('"undo.by" must be restore or compensate')
        if not isinstance(undo.get("operationId"), str) or not undo["operationId"]:
            raise Invalid('"undo.operationId" must name an operation')
        normal["undo"] = {"by": undo["by"], "operationId": undo["operationId"]}
        if "within" in undo:
            if not isinstance(undo["within"], str) or not DURATION.match(undo["within"]):
                raise Invalid('"undo.within" must be an ISO 8601 duration')
            normal["undo"]["within"] = undo["within"]

    if "preview" in declaration:
        preview = declaration["preview"]
        if not isinstance(preview, dict):
            raise Invalid('"preview" must be an object')
        if nothing:
            raise Invalid("there is nothing to preview")
        _members(preview, ("parameter", "value"), "preview")
        if not isinstance(preview.get("parameter"), str) or not preview["parameter"]:
            raise Invalid('"preview.parameter" must name a parameter')
        normal["preview"] = {"parameter": preview["parameter"], "value": preview.get("value", True)}
    return normal


def classify(normal):
    """Section 5: how far the effect can be taken back."""
    if normal["state"] == "none" and not normal["external"]:
        return "read"
    undo = normal.get("undo")
    if undo is None:
        return "irreversible"
    if undo["by"] == "restore" and not normal["external"]:
        return "reversible"
    return "compensable"


def annotations(normal):
    """Section 6.2: the projection onto MCP tool annotations."""
    cls = classify(normal)
    additive = normal["state"] == "add" and not normal["external"]
    return {
        "readOnlyHint": cls == "read",
        "destructiveHint": cls in ("compensable", "irreversible") and not additive,
        "idempotentHint": normal["idempotent"],
        "openWorldHint": bool(normal["external"]),
    }


def consequential(normal):
    """Section 6.3: the projection onto x-openai-isConsequential."""
    return classify(normal) != "read"


def findings(normal, method):
    """Section 7: contradictions between a declaration and its HTTP method."""
    method, cls, out = method.upper(), classify(normal), []
    if method in SAFE and cls != "read":
        out.append("effect_unsafe_method")
    if method == "DELETE" and cls == "read":
        out.append("effect_contradicts_method")
    if method in ("PUT", "DELETE") and not normal["idempotent"]:
        out.append("effect_not_idempotent")
    return out


def run(path):
    doc = json.load(open(path, encoding="utf-8"))
    failed = 0
    for v in doc["vectors"]:
        want = v["expect"]
        try:
            normal = normalize(v["declaration"], v["method"])
            got = {
                "normal": normal,
                "class": classify(normal),
                "annotations": annotations(normal),
                "consequential": consequential(normal),
                "findings": findings(normal, v["method"]),
            }
        except Invalid:
            got = {"invalid": True}
        if got != want:
            failed += 1
            print(f"FAIL {v['id']}\n  want {json.dumps(want, sort_keys=True)}\n  got  {json.dumps(got, sort_keys=True)}")
    print(f"{len(doc['vectors']) - failed} of {len(doc['vectors'])} effect vectors pass")
    return failed


if __name__ == "__main__":
    sys.exit(1 if run(sys.argv[1] if len(sys.argv) > 1 else "standards/vectors/effects.json") else 0)
