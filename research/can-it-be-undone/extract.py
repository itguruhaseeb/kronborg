"""Extract delete operations from a checkout of the APIs.guru OpenAPI directory.

Usage: python3 extract.py <openapi-directory>/APIs data/

Needs PyYAML built with libyaml. The study used commit f04b8d0 (20 April 2026).
"""
import collections
import gzip
import json
import os
import re
import sys
from multiprocessing import Pool

import yaml

METHODS = ("get", "head", "post", "put", "patch", "delete")


def newest(root):
    """Return the definition file of the newest version of each API."""
    apis = {}
    for folder, _, files in os.walk(root):
        names = sorted(f for f in files if f in ("openapi.yaml", "swagger.yaml"))
        if names:
            api, version = os.path.split(folder)
            key = tuple(int(n) for n in re.findall(r"\d+", version))
            candidate = (key, version, os.path.join(folder, names[0]))
            if api not in apis or candidate > apis[api]:
                apis[api] = candidate
    return [(os.path.relpath(a, root), v[2]) for a, v in sorted(apis.items())]


def read(item):
    api, path = item
    try:
        with open(path, encoding="utf8") as f:
            doc = yaml.load(f, Loader=yaml.CSafeLoader)
    except Exception as error:  # any unreadable file is counted, not hidden
        return api, None, type(error).__name__
    out = []
    for route, entry in (doc.get("paths") or {}).items():
        if not isinstance(entry, dict):
            continue
        for method in METHODS:
            op = entry.get(method)
            if isinstance(op, dict):
                out.append((method, {
                    "provider": api.split("/")[0], "api": api, "path": route,
                    "id": str(op.get("operationId") or ""),
                    "summary": str(op.get("summary") or ""),
                    "description": str(op.get("description") or "")}))
    return api, out, None


if __name__ == "__main__":
    root, target = sys.argv[1:3]
    files = newest(root)
    methods, failed, empty, deletes = collections.Counter(), 0, 0, []
    with Pool() as pool:
        for api, ops, error in pool.imap(read, files, chunksize=4):
            if error:
                failed += 1
                continue
            empty += not ops
            for method, op in ops:
                methods[method] += 1
                if method == "delete":
                    deletes.append(op)
    deletes.sort(key=lambda o: (o["provider"], o["api"], o["path"]))
    with open(os.path.join(target, "deletes.jsonl.gz"), "wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as f:
            for op in deletes:
                f.write((json.dumps(op, ensure_ascii=False) + "\n").encode())
    with open(os.path.join(target, "corpus.json"), "w") as f:
        json.dump({"apis": len(files), "failed_to_parse": failed, "without_operations": empty,
                   "operations": dict(sorted(methods.items()))}, f, indent=2)
        f.write("\n")
