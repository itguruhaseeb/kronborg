#!/usr/bin/env python3
"""Checks that the JSON Schema and the effect vectors agree on which declarations are valid.

Needs the `jsonschema` package. The other reference scripts need only the standard library.

    python3 standards/reference/schema.py
"""
import json
import pathlib
import sys

import jsonschema

root = pathlib.Path(__file__).resolve().parent.parent
schema = json.loads((root / "schemas" / "x-effect.schema.json").read_text(encoding="utf-8"))
jsonschema.Draft202012Validator.check_schema(schema)
validator = jsonschema.Draft202012Validator(schema)
vectors = json.loads((root / "vectors" / "effects.json").read_text(encoding="utf-8"))["vectors"]
wrong = 0
for v in vectors:
    if validator.is_valid(v["declaration"]) == bool(v["expect"].get("invalid")):
        wrong += 1
        print(f"FAIL {v['id']}: schema and vector disagree")
print(f"{len(vectors) - wrong} of {len(vectors)} declarations judged the same by schema and vectors")
sys.exit(1 if wrong else 0)
