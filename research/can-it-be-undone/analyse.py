"""Recompute the numbers in the paper from the files in data/. Standard library only.

Usage: python3 analyse.py
"""
import collections
import csv
import gzip
import json
import os
import random
import re
import statistics

HERE = os.path.dirname(os.path.abspath(__file__))
VOCABULARY = re.compile(
    r"irreversib|revers(?:e|ed|ible|ing)\b"
    r"|(?:can ?not|can't|can not) be (?:undone|reverted|recovered|restored|reversed)"
    r"|\bundo\b|\bundone\b|undelet|permanent(?:ly)?\b|recover(?:ed|able|y)?\b"
    r"|\brestor(?:e|ed|ing|able)\b|soft[- ]delet|\btrash\b|recycle bin|hard[- ]delet"
    r"|\bunrecoverable|no longer be (?:recovered|restored)|\barchiv", re.I)


def data(name):
    return os.path.join(HERE, "data", name)


def text(op):
    return " ".join(re.sub("<[^>]+>", " ", op["summary"] + " | " + op["description"]).split())


def words(op):
    return len(re.sub("<[^>]+>", " ", op["summary"] + " " + op["description"]).split())


def wilson(k, n, z=1.959964):
    p, d = k / n, 1 + z * z / n
    half = z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5
    return tuple(round(100 * (p + z * z / (2 * n) + s * half) / d, 1) for s in (-1, 1))


def main():
    with gzip.open(data("deletes.jsonl.gz"), "rt", encoding="utf8") as f:
        ops = [json.loads(line) for line in f]
    corpus = json.load(open(data("corpus.json")))
    print("corpus", corpus, "total", sum(corpus["operations"].values()))

    total = collections.Counter(o["provider"] for o in ops)
    matches = [o for o in ops if VOCABULARY.search(text(o))]
    with open(data("match-labels.csv"), newline="", encoding="utf8") as f:
        labels = {(r["provider"], r["text"]): r["says_something_about_recovery"] == "yes"
                  for r in csv.DictReader(f)}
    stated = collections.Counter(o["provider"] for o in matches
                                 if labels[o["provider"], text(o)[:400]])
    yes, n = sum(stated.values()), len(ops)
    print(f"deletes {n}, providers {len(total)}, matches {len(matches)}"
          f" ({len(matches) / n:.1%}), distinct texts {len(labels)}")
    print(f"say something {yes} ({yes / n:.1%}), false matches {len(matches) - yes}"
          f" ({1 - yes / len(matches):.0%})")

    names, rng, shares = sorted(total), random.Random(1), []
    for _ in range(4000):
        draw = rng.choices(names, k=len(names))
        shares.append(sum(stated[p] for p in draw) / sum(total[p] for p in draw))
    shares.sort()
    print(f"95% interval, resampling providers: {shares[100]:.1%} to {shares[3899]:.1%}")
    print(f"mean of provider shares {statistics.mean(stated[p] / total[p] for p in names):.1%},"
          f" providers with one {len(stated)} ({len(stated) / len(names):.1%})")
    ms = "microsoft.com"
    print(f"Microsoft {total[ms]}; without it {yes - stated[ms]} of {n - total[ms]}"
          f" ({(yes - stated[ms]) / (n - total[ms]):.1%})")

    lengths = sorted(map(words, ops))
    print(f"words: median {lengths[n // 2]}, none {lengths.count(0)} ({lengths.count(0) / n:.1%}),"
          f" five or fewer {sum(w <= 5 for w in lengths)} ({sum(w <= 5 for w in lengths) / n:.1%})")

    with open(data("sample-labels.csv"), newline="", encoding="utf8") as f:
        sample = list(csv.DictReader(f))
    for wanted in (("clear",), ("clear", "borderline")):
        k = sum(r["label"] in wanted for r in sample)
        print("sample", "+".join(wanted), k, "of", len(sample), f"{k / len(sample):.1%}",
              wilson(k, len(sample)))
    clear = [r for r in sample if r["label"] == "clear"]
    print("vocabulary finds", sum(bool(VOCABULARY.search(r["text"])) for r in clear),
          "of", len(clear), "clear cases")

    with open(data("vendors.csv"), newline="") as f:
        vendors = [(r["vendor"], int(r["deletes"]), int(r["matches"])) for r in csv.DictReader(f)]
    d, m = sum(v[1] for v in vendors), sum(v[2] for v in vendors)
    print(f"vendors {len(vendors)}: {m} of {d} ({m / d:.1%}),"
          f" median {statistics.median(v[2] / v[1] for v in vendors):.1%}")


if __name__ == "__main__":
    main()
