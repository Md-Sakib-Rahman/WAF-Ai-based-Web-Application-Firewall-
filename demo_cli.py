"""
MVP demo: walks through every layer of the WAF, one phase at a time.

Run: python3 demo_cli.py
"""

import sys
import time

from security.regex_engine import route_request
from security.ai_engine import clean_text, score, score_clean_text
from security.waf_pipeline import process_request, async_review_pass_request, Policy
from database import logger


def header(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def pause():
    input("\n  [press Enter to continue] ")


CURATED_EXAMPLES = [
    ("SQL Injection", "GET /blog/index.php?id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--"),
    ("Path Traversal", "GET /../../../../../../etc/passwd"),
    ("XSS", "GET /blog/index.php/2020/04/04/%3Cscript%3Ealert(1)%3C/script%3E"),
    ("Command Injection", "GET /blog/index.php?cmd=%3Bcat%20/etc/passwd"),
    ("Ambiguous (regex unsure)", "GET /blog/index.php?note=select+name+from+users"),
    ("Benign (blog post)", "GET /blog/index.php/2020/04/04/some-post/"),
    ("Benign (asset)", "GET /blog/wp-content/uploads/2020/04/photo.jpg"),
]


def demo_regex_layer():
    header("PHASE A: Regex Layer (rulebooks A / B / C)")
    print("  Fast, deterministic first line of defense.")
    print("  Rulebook A = high-confidence BLOCK. B/C = routed to ML for a second opinion.\n")
    for label, text in CURATED_EXAMPLES:
        result = route_request(clean_text(text))
        print(f"  [{label:20}] verdict={result['verdict']:12} rulebook={result['rulebook']}")


def demo_ml_layer():
    header("PHASE B: XGBoost Scoring Engine")
    print("  Trained on SR-BH HTTP traffic (TF-IDF char n-grams + 8 engineered features).")
    print("  Recovered after finding a file-overwrite bug in the original training notebook,")
    print("  retrained, and validated against Cell 9's original metrics.\n")
    for label, text in CURATED_EXAMPLES:
        s = score(text)
        print(f"  [{label:20}] score={s:.4f}")


def demo_full_pipeline():
    header("FULL PIPELINE: Regex -> XGBoost -> Verdict")
    print("  Rulebook A blocks match immediately (no ML call needed).")
    print("  Rulebook B/C matches get a synchronous XGBoost opinion.")
    print("  Everything else (regex PASS) is served immediately, then reviewed async.\n")
    for label, text in CURATED_EXAMPLES:
        result = process_request(text, policy=Policy.PERMISSIVE)
        logger.log_verdict(text, result)
        print(f"  [{label:20}] verdict={result['verdict']:5} source={result['source']:11} "
              f"score={result['xgb_score']}")


def demo_repeat_offender():
    header("DETECT-THEN-BLOCK: Repeat Offender Handling")
    print("  A time-based blind SQLi that regex misses entirely (no keyword match).")
    print("  Watch what happens on request #1 vs #2 from the same attacker IP.\n")

    attack_text = "GET /blog%22%26sleep+15%26%22/index.php/2020/04/04/some-post"
    attacker_ip = "203.0.113.42"

    print(f"  Request #1 from {attacker_ip}:")
    first = process_request(attack_text, source_ip=attacker_ip)
    logger.log_verdict(attack_text, first)
    print(f"    verdict={first['verdict']}  source={first['source']}  "
          f"sampled_for_async_review={first['sampled_for_async_review']}")
    print("    (regex missed it -> served as PASS, no synchronous ML check on this path)")

    print("\n  Background worker runs async review...")
    time.sleep(0.3)
    review = async_review_pass_request(first["decoded_text"], source_ip=attacker_ip)
    logger.log_verdict(attack_text, {**first, "xgb_score": review["score"]}, is_async_review=True)
    print(f"    async score={review['score']:.4f}  flagged={review['flagged']}  "
          f"blocked_ip={review['blocked_ip']}")

    print(f"\n  Request #2 from {attacker_ip} (moments later):")
    second = process_request(attack_text, source_ip=attacker_ip)
    logger.log_verdict(attack_text, second)
    print(f"    verdict={second['verdict']}  source={second['source']}")
    print("    (blocked instantly -- IP flagged from async review, regex/XGBoost never even ran)")


def demo_logging():
    header("LOGGING: Every Verdict Recorded")
    counts = logger.verdict_counts()
    print(f"  Verdict counts so far this session: {counts}")
    print(f"\n  Most recent 5 log entries:")
    for row in logger.recent_logs(5):
        print(f"    [{row['id']}] {row['verdict']:5} source={row['source']:11} "
              f"score={row['xgb_score']}  text={row['request_text'][:50]!r}")


def demo_interactive():
    header("TRY YOUR OWN REQUEST")
    print("  Type a request to check (or press Enter to skip this section).")
    text = input("  > ").strip()
    if not text:
        return
    result = process_request(text, policy=Policy.PERMISSIVE)
    logger.log_verdict(text, result)
    print(f"\n  verdict={result['verdict']}  source={result['source']}  "
          f"score={result['xgb_score']}  needs_review={result['needs_review']}")


def main():
    logger.init_db()
    print("WAF MVP Demo")
    print("Ctrl+C to exit at any point.")

    interactive = "--auto" not in sys.argv

    demo_regex_layer()
    if interactive:
        pause()
    demo_ml_layer()
    if interactive:
        pause()
    demo_full_pipeline()
    if interactive:
        pause()
    demo_repeat_offender()
    if interactive:
        pause()
    demo_logging()
    if interactive:
        demo_interactive()

    print("\nDone.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nExiting.")