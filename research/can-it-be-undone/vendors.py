"""Count matching delete operations in downloaded vendor definitions.

Usage: python3 vendors.py <folder with the files named in data/vendor-sha256.txt>

The files are not republished here. Their hashes identify the versions that were read.
"""
import csv
import json
import os
import re
import sys

import yaml

from analyse import VOCABULARY, data

NAMES = {"asana": "Asana", "box": "Box", "cloudflare": "Cloudflare", "discord": "Discord",
         "github": "GitHub", "gitlab": "GitLab", "graph": "Microsoft Graph", "intercom": "Intercom",
         "k8s": "Kubernetes", "linode": "Linode", "netlify": "Netlify", "openai": "OpenAI",
         "sentry": "Sentry", "stripe": "Stripe", "twilio": "Twilio"}
CONFIRM = "x-forge-require-confirmation"

rows = []
for file in sorted(os.listdir(sys.argv[1])):
    stem, kind = os.path.splitext(file)
    if stem not in NAMES or kind not in (".json", ".yaml", ".yml"):
        continue
    with open(os.path.join(sys.argv[1], file), encoding="utf8") as f:
        doc = json.load(f) if kind == ".json" else yaml.load(f, Loader=yaml.CSafeLoader)
    ops = [(m, o) for item in doc["paths"].values() if isinstance(item, dict)
           for m, o in item.items() if isinstance(o, dict)]
    texts = [re.sub("<[^>]+>", " ", f"{o.get('summary') or ''}\n{o.get('description') or ''}")
             for m, o in ops if m == "delete"]
    rows.append((NAMES[stem], len(texts), sum(bool(VOCABULARY.search(t)) for t in texts)))
    marked = [m for m, o in ops if CONFIRM in o]
    if marked:
        print(NAMES[stem], CONFIRM, "on", len(marked), "operations,", marked.count("delete"), "deletes")
with open(data("vendors.csv"), "w", newline="") as f:
    out = csv.writer(f, lineterminator="\n")
    out.writerow(("vendor", "deletes", "matches"))
    out.writerows(sorted(rows, key=lambda r: -r[2] / r[1]))
