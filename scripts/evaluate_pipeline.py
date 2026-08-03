"""
Phase B deliverable: end-to-end pipeline evaluation.

Runs srbh_test.csv through two things and compares them:
    1. The FULL PIPELINE (regex -> XGBoost -> policy), via
       waf_pipeline.process_request().
    2. XGBOOST ALONE (bypass regex entirely, score every row directly,
       threshold at 0.5) -- matching Cell 9's own methodology, so this
       is an apples-to-apples comparison against the numbers you
       already have (f1=0.979063, precision=0.996034, recall=0.962661
       for the original in_distribution row).

Per the phase plan: "the pipeline should not be dramatically worse than
XGBoost alone (if it is, your regex rules are hurting more than
helping)." This script produces the numbers to check that against.

Usage:
    python scripts/evaluate_pipeline.py --dataset datasets/srbh_test.csv --policy permissive
    python scripts/evaluate_pipeline.py --dataset datasets/srbh_test.csv --policy strict
"""

import argparse
import sys
import time
from pathlib import Path

# Ensure the project root (parent of this scripts/ dir) is importable,
# regardless of how this script is invoked (python3 scripts/evaluate_pipeline.py
# only puts scripts/ itself on sys.path, not the project root).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

from security.waf_pipeline import process_request, Policy
from security.ai_engine import score


def evaluate(df, policy):
    sources = {"regex_a": 0, "xgboost": 0, "regex_pass": 0}
    needs_review_count = 0
    pipeline_preds = []

    start = time.time()
    for text in df["request_text"]:
        result = process_request(text, policy=policy)
        pipeline_preds.append(1 if result["verdict"] == "BLOCK" else 0)
        sources[result["source"]] += 1
        if result["needs_review"]:
            needs_review_count += 1
    elapsed = time.time() - start

    return pipeline_preds, sources, needs_review_count, elapsed


def evaluate_xgboost_alone(df):
    scores = []
    start = time.time()
    for text in df["request_text"]:
        scores.append(score(text))
    elapsed = time.time() - start
    preds = [1 if s >= 0.5 else 0 for s in scores]
    return preds, elapsed


def print_metrics(label, y_true, y_pred):
    f1 = f1_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred)
    rec = recall_score(y_true, y_pred)
    print(f"{label}")
    print(f"  f1={f1:.4f}  precision={prec:.4f}  recall={rec:.4f}")
    return f1, prec, rec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True, help="Path to mixed-label CSV (request_text, label_binary columns)")
    parser.add_argument("--policy", default="permissive", choices=["strict", "permissive"])
    parser.add_argument("--limit", type=int, default=None, help="Optionally limit to first N rows, for a quick run")
    args = parser.parse_args()

    df = pd.read_csv(args.dataset, usecols=["request_text", "label_binary"])
    if args.limit:
        df = df.head(args.limit)
    y_true = df["label_binary"].values
    print(f"Loaded {len(df)} rows ({y_true.sum()} attacks, {len(df) - y_true.sum()} benign)\n")

    policy = Policy(args.policy)

    print(f"=== Full pipeline (policy={policy.value}) ===")
    pipeline_preds, sources, needs_review_count, elapsed = evaluate(df, policy)
    print(f"  done in {elapsed:.1f}s ({len(df)/elapsed:.0f} req/s)")
    print(f"  source breakdown: regex_a={sources['regex_a']}  xgboost={sources['xgboost']}  regex_pass={sources['regex_pass']}")
    print(f"  flagged for review: {needs_review_count} ({100*needs_review_count/len(df):.2f}%)")
    pipeline_f1, pipeline_prec, pipeline_rec = print_metrics("  Pipeline metrics:", y_true, pipeline_preds)

    print(f"\n=== XGBoost alone (threshold=0.5, bypasses regex entirely) ===")
    xgb_preds, xgb_elapsed = evaluate_xgboost_alone(df)
    print(f"  done in {xgb_elapsed:.1f}s ({len(df)/xgb_elapsed:.0f} req/s)")
    xgb_f1, xgb_prec, xgb_rec = print_metrics("  XGBoost-alone metrics:", y_true, xgb_preds)

    print(f"\n=== Comparison ===")
    print(f"  F1:        pipeline={pipeline_f1:.4f}  xgboost_alone={xgb_f1:.4f}  delta={pipeline_f1-xgb_f1:+.4f}")
    print(f"  Precision: pipeline={pipeline_prec:.4f}  xgboost_alone={xgb_prec:.4f}  delta={pipeline_prec-xgb_prec:+.4f}")
    print(f"  Recall:    pipeline={pipeline_rec:.4f}  xgboost_alone={xgb_rec:.4f}  delta={pipeline_rec-xgb_rec:+.4f}")
    print(f"  Throughput: pipeline={len(df)/elapsed:.0f} req/s  xgboost_alone={len(df)/xgb_elapsed:.0f} req/s")
    print()
    print("Per the phase plan: pipeline should not be DRAMATICALLY worse than XGBoost alone.")
    print("If it is, the regex rules are hurting more than helping -- investigate rulebook A/B FP rates first.")
    print(f"Compare against Cell 9's original in_distribution XGBoost row:")
    print(f"  f1=0.979063  precision=0.996034  recall=0.962661")


if __name__ == "__main__":
    main()