"""
Phase A deliverable: evaluation script.

Measures, per rulebook:
    - catch rate against a known-attack dataset (e.g. FuzzDB payloads)
    - false-positive rate against a known-benign dataset (e.g. SR-BH)

ASSUMPTION (flagging this explicitly — I don't have your actual FuzzDB
/ SR-BH files, so I can't confirm their real format):
    - .csv files are expected to have a "text" column holding the raw
      request/payload string. If your file uses a different column
      name, pass it via --text-col.
    - .txt files are expected to have one request per line.
    If your Cell 9 datasets look different from this (e.g. a "label"
    column that mixes both attack and benign rows in one file), tell
    me the actual schema and I'll adjust the loader rather than have
    you reshape your data to fit this script.

Usage (separate attack-only and benign-only files, e.g. FuzzDB export):
    python scripts/evaluate_regex.py \
        --attacks path/to/fuzzdb_attacks.csv \
        --benign  path/to/srbh_benign.csv

Usage (single mixed-label file, e.g. srbh_test.csv with a label column):
    python scripts/evaluate_regex.py \
        --combined path/to/srbh_test.csv \
        --text-col request_text \
        --label-col label_binary \
        --attack-label 1

Output:
    Per-rulebook breakdown printed to stdout:
        - attack catch rate (what fraction of attack rows got
          BLOCK/UNCERTAIN_B/UNCERTAIN_C instead of PASS, broken out by
          which rulebook actually caught it)
        - benign false-positive rate (what fraction of benign rows got
          flagged by each rulebook)
"""

import argparse
import csv
import sys
import urllib.parse
from pathlib import Path

# Allow running this script directly from the scripts/ directory.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from security.regex_engine import route_request


def load_requests(path, text_col="text"):
    """Load request strings from a .csv or .txt file.

    Returns a list of strings. See module docstring for the format
    assumptions this makes.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"No such file: {path}")

    if path.suffix.lower() == ".csv":
        rows = []
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            if text_col not in reader.fieldnames:
                raise ValueError(
                    f"Column '{text_col}' not found in {path}. "
                    f"Available columns: {reader.fieldnames}. "
                    f"Pass --text-col to match your actual schema."
                )
            for row in reader:
                rows.append(row[text_col])
        return rows

    # Fall back to plain text: one request per line.
    with open(path, encoding="utf-8", errors="replace") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


def load_and_split_combined(path, text_col, label_col, attack_label):
    """Load a single mixed-label CSV and split into (attack_texts, benign_texts).

    attack_label is compared against the label column as a string, so it
    works whether the CSV stores labels as 1/0, "1"/"0", or similar —
    but NOT if labels are things like "attack"/"benign" strings; in that
    case pass --attack-label with the exact string value used (e.g.
    --attack-label attack).
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"No such file: {path}")

    attack_texts, benign_texts = [], []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        missing = [c for c in (text_col, label_col) if c not in reader.fieldnames]
        if missing:
            raise ValueError(
                f"Column(s) {missing} not found in {path}. "
                f"Available columns: {reader.fieldnames}."
            )
        for row in reader:
            if row[label_col] == str(attack_label):
                attack_texts.append(row[text_col])
            else:
                benign_texts.append(row[text_col])
    return attack_texts, benign_texts


def url_decode_repeated(text, max_passes=3):
    """Percent-decode text up to max_passes times, stopping early once a
    pass produces no change (handles single- and double-encoded payloads
    like %2528 -> %28 -> "(" without looping forever on adversarial input).
    """
    for _ in range(max_passes):
        decoded = urllib.parse.unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def evaluate_attacks(requests, url_decode=False):
    """Catch rate per rulebook against a set of known attacks.

    Returns a dict: {"A": count, "B": count, "C": count, "MISSED": count}
    where each count is how many requests were caught by that rulebook
    (or missed entirely, i.e. verdict == PASS).
    """
    tally = {"A": 0, "B": 0, "C": 0, "MISSED": 0}
    total = len(requests)
    for text in requests:
        if url_decode:
            text = url_decode_repeated(text)
        result = route_request(text)
        rulebook = result["rulebook"]
        if rulebook is None:
            tally["MISSED"] += 1
        else:
            tally[rulebook] += 1
    return tally, total


def evaluate_benign(requests, url_decode=False):
    """False-positive rate per rulebook against known-benign traffic.

    Returns a dict: {"A": count, "B": count, "C": count, "CLEAN": count}
    where each count under A/B/C is a request that rulebook incorrectly
    flagged, and CLEAN is requests that correctly passed through.
    """
    tally = {"A": 0, "B": 0, "C": 0, "CLEAN": 0}
    total = len(requests)
    for text in requests:
        if url_decode:
            text = url_decode_repeated(text)
        result = route_request(text)
        rulebook = result["rulebook"]
        if rulebook is None:
            tally["CLEAN"] += 1
        else:
            tally[rulebook] += 1
    return tally, total


def pct(count, total):
    if total == 0:
        return "n/a"
    return f"{100.0 * count / total:.2f}%"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attacks", help="Path to known-attack-only dataset (csv or txt)")
    parser.add_argument("--benign", help="Path to known-benign-only dataset (csv or txt)")
    parser.add_argument("--combined", help="Path to a single mixed-label CSV (use with --label-col)")
    parser.add_argument("--text-col", default="text", help="Column name holding request text (default: text)")
    parser.add_argument("--label-col", default="label", help="Column name holding attack/benign label, for --combined mode (default: label)")
    parser.add_argument("--attack-label", default="1", help="Value in --label-col that marks a row as an attack (default: 1)")
    parser.add_argument("--url-decode", action="store_true", help="Percent-decode each request (up to 3 passes) before routing — use this if your dataset stores raw/encoded HTTP request text")
    args = parser.parse_args()

    if args.combined:
        if args.attacks or args.benign:
            parser.error("--combined cannot be used together with --attacks/--benign")
        attack_requests, benign_requests = load_and_split_combined(
            args.combined, args.text_col, args.label_col, args.attack_label
        )
        attack_source = f"{args.combined} (label={args.attack_label})"
        benign_source = f"{args.combined} (label!={args.attack_label})"
    else:
        if not (args.attacks and args.benign):
            parser.error("Provide either --combined, or both --attacks and --benign")
        attack_requests = load_requests(args.attacks, args.text_col)
        benign_requests = load_requests(args.benign, args.text_col)
        attack_source = args.attacks
        benign_source = args.benign

    attack_tally, attack_total = evaluate_attacks(attack_requests, url_decode=args.url_decode)
    benign_tally, benign_total = evaluate_benign(benign_requests, url_decode=args.url_decode)

    print(f"\n=== Attack catch rate ({attack_total} samples from {attack_source}) ===")
    caught = attack_total - attack_tally["MISSED"]
    print(f"  Overall caught (any rulebook): {caught}/{attack_total} ({pct(caught, attack_total)})")
    print(f"  Caught by Rulebook A (BLOCK):        {attack_tally['A']:>5} ({pct(attack_tally['A'], attack_total)})")
    print(f"  Caught by Rulebook B (UNCERTAIN_B):  {attack_tally['B']:>5} ({pct(attack_tally['B'], attack_total)})")
    print(f"  Caught by Rulebook C (UNCERTAIN_C):  {attack_tally['C']:>5} ({pct(attack_tally['C'], attack_total)})")
    print(f"  Missed entirely (PASS):              {attack_tally['MISSED']:>5} ({pct(attack_tally['MISSED'], attack_total)})")

    print(f"\n=== Benign false-positive rate ({benign_total} samples from {benign_source}) ===")
    print(f"  Flagged by Rulebook A (BLOCK):       {benign_tally['A']:>5} ({pct(benign_tally['A'], benign_total)})  <- must be ~0%")
    print(f"  Flagged by Rulebook B (UNCERTAIN_B): {benign_tally['B']:>5} ({pct(benign_tally['B'], benign_total)})")
    print(f"  Flagged by Rulebook C (UNCERTAIN_C): {benign_tally['C']:>5} ({pct(benign_tally['C'], benign_total)})")
    print(f"  Correctly passed (CLEAN):            {benign_tally['CLEAN']:>5} ({pct(benign_tally['CLEAN'], benign_total)})")

    if benign_total > 0 and benign_tally["A"] > 0:
        print(
            f"\n  WARNING: Rulebook A flagged {benign_tally['A']} benign request(s). "
            f"Per the phase plan, any A rule with nonzero FP should be demoted to B."
        )


if __name__ == "__main__":
    main()