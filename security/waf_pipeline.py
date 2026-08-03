"""
Phase B deliverable: the full WAF request pipeline.

Combines the regex layer (security/regex_engine.py) and the XGBoost
scoring engine (security/ai_engine.py) into a single decision function.

DECODING: this module owns the single upstream URL-decode step. Both
regex_engine (decode-agnostic by design -- see its docstring) and
ai_engine receive the SAME decoded+lowercased text. Decoding twice would
be wasteful and risks the two layers silently seeing different input if
decode logic ever drifted between them.

POLICY SWITCH: XGBoost scores in the middle zone (PASS_THRESHOLD <=
score <= BLOCK_THRESHOLD) are ambiguous by construction -- neither
confidently benign nor confidently an attack. Two deployment-level
policies are available, chosen at call time, not hardcoded:

    Policy.STRICT      -- fail-closed. Middle zone -> BLOCK.
                          For high-stakes deployments (healthcare,
                          banking) where a false block is preferable
                          to letting an ambiguous request through.
    Policy.PERMISSIVE  -- fail-open. Middle zone -> PASS, but every
                          such request is flagged (needs_review=True)
                          for the Phase D review queue.
                          For deployments where availability matters
                          more and a human reviews borderline cases
                          after the fact.

Real numbers from srbh_test.csv (the recovered, validated model,
xgb_model_cpu.joblib): 8.68% of attacks and 13.30% of benign traffic
land in this middle zone. Neither policy is "free" -- STRICT blocks
some of that 13.30% legitimate traffic, PERMISSIVE lets through some of
that 8.68% of attacks until a human reviews them. This is a real
per-deployment tradeoff, which is why it's a runtime switch, not a
single hardcoded choice.
"""

from enum import Enum
import random

from security.regex_engine import route_request
from security.ai_engine import clean_text, score_clean_text

# ---------------------------------------------------------------------
# Naive in-memory IP blocklist -- module-level set. NOT persisted across
# restarts, NOT shared across multiple processes/workers. This is a
# placeholder for a real store (Redis, or a table in Phase C's logging
# DB) that would back this in production. Good enough to demonstrate
# the detect-then-block-repeat-offenders mechanism now; revisit before
# any real deployment with more than one worker process.
# ---------------------------------------------------------------------
_blocked_ips = set()


def is_ip_blocked(source_ip):
    return source_ip is not None and source_ip in _blocked_ips


def block_ip(source_ip, reason=""):
    if source_ip is not None:
        _blocked_ips.add(source_ip)


def notify_operator(source_ip, decoded_text, score, reason=""):
    """Placeholder for real alerting (email/Slack/PagerDuty/etc).

    Deliberately a stub for now, per project scoping -- real
    notification wiring is future work. Currently just prints so the
    async-review flow is visible/testable end to end.
    """
    print(
        f"[NOTIFY-STUB] IP {source_ip!r} flagged by async review "
        f"(score={score:.4f}): {decoded_text!r}"
    )

# Confident-zone thresholds. These came from the phase plan and were
# validated against the recovered model on srbh_test.csv (see
# WORKLOG_PHASE_B.md) -- not re-derived here. Revisit only alongside a
# fresh evaluation run, via Phase E's regression gate once it exists.
PASS_THRESHOLD = 0.05
BLOCK_THRESHOLD = 0.95

# Fraction of regex-PASS requests selected for async XGBoost scoring.
# Changed from the phase plan's original 1% to 1.0 (ALL regex-PASS
# requests get async-scored) per an explicit design decision: since
# regex_pass requests get zero synchronous ML scrutiny, sampling only
# 1% meant ~99% of whatever regex missed had NO backstop at all --
# confirmed as a real, severe recall gap by evaluate_pipeline.py
# (recall dropped from 96.3% to 63.9% against XGBoost-alone on
# srbh_test.csv). Scoring 100% async, then blocking the source IP on a
# confident flag, recovers most of that security value for repeat
# offenders without paying the full synchronous-scoring throughput cost
# on every single request. The tradeoff: the FIRST malicious request
# from a given IP still gets through once, since the verdict is already
# served (PASS) by the time the async score comes back.
SAMPLE_RATE = 1.0


class Policy(str, Enum):
    STRICT = "strict"          # fail-closed: middle zone -> BLOCK
    PERMISSIVE = "permissive"  # fail-open: middle zone -> PASS + flag for review


def _apply_policy(score_value, policy):
    """Turn an XGBoost score into (verdict, needs_review), given the
    confident thresholds and the policy for the ambiguous middle zone."""
    if score_value < PASS_THRESHOLD:
        return "PASS", False
    if score_value > BLOCK_THRESHOLD:
        return "BLOCK", False
    if policy == Policy.STRICT:
        return "BLOCK", True
    return "PASS", True


def process_request(raw_text, policy=Policy.PERMISSIVE, source_ip=None, sample_rate=SAMPLE_RATE, rng=None):
    if isinstance(policy, str):
        policy = Policy(policy)
    if rng is None:
        rng = random

    if is_ip_blocked(source_ip):
        return {
            "verdict": "BLOCK",
            "source": "ip_blocklist",
            "regex_result": None,
            "xgb_score": None,
            "policy_used": policy.value,
            "needs_review": False,
            "decoded_text": None,
            "sampled_for_async_review": False,
            "source_ip": source_ip,
        }

    decoded = clean_text(raw_text)
    regex_result = route_request(decoded)

    if regex_result["verdict"] == "BLOCK":
        return {
            "verdict": "BLOCK",
            "source": "regex_a",
            "regex_result": regex_result,
            "xgb_score": None,
            "policy_used": policy.value,
            "needs_review": False,
            "decoded_text": decoded,
            "sampled_for_async_review": False,
            "source_ip": source_ip,
        }

    if regex_result["verdict"] in ("UNCERTAIN_B", "UNCERTAIN_C"):
        xgb_score = score_clean_text(decoded)
        verdict, needs_review = _apply_policy(xgb_score, policy)
        return {
            "verdict": verdict,
            "source": "xgboost",
            "regex_result": regex_result,
            "xgb_score": xgb_score,
            "policy_used": policy.value,
            "needs_review": needs_review,
            "decoded_text": decoded,
            "sampled_for_async_review": False,
            "source_ip": source_ip,
        }

    sampled = rng.random() < sample_rate
    return {
        "verdict": "PASS",
        "source": "regex_pass",
        "regex_result": regex_result,
        "xgb_score": None,
        "policy_used": policy.value,
        "needs_review": False,
        "decoded_text": decoded,
        "sampled_for_async_review": sampled,
        "source_ip": source_ip,
    }


def async_review_pass_request(decoded_text, source_ip=None, block_threshold=BLOCK_THRESHOLD):
    xgb_score = score_clean_text(decoded_text)
    flagged = xgb_score > block_threshold
    blocked_ip = False
    if flagged and source_ip is not None:
        block_ip(source_ip, reason=f"async review score={xgb_score:.4f}")
        notify_operator(source_ip, decoded_text, xgb_score)
        blocked_ip = True
    return {"score": xgb_score, "flagged": flagged, "blocked_ip": blocked_ip}


if __name__ == "__main__":
    samples = [
        "id=1 UNION SELECT username,password FROM users",
        "search=O'Brien's Pub",
        "GET /blog/index.php/2020/04/04/some-post/",
        "GET /../../../../../../boot.ini",
    ]
    for s in samples:
        strict = process_request(s, policy=Policy.STRICT)
        permissive = process_request(s, policy=Policy.PERMISSIVE)
        print(f"{s!r}")
        print(f"  strict:     {strict['verdict']:5} (source={strict['source']:11} score={strict['xgb_score']} review={strict['needs_review']})")
        print(f"  permissive: {permissive['verdict']:5} (source={permissive['source']:11} score={permissive['xgb_score']} review={permissive['needs_review']})")
        print()

    print("--- Detect-then-block-repeat-offender demo ---")
    attack_text = "GET /blog%22%26sleep+15%26%22/index.php/2020/04/04/voluptas-alias-ut-iure-dicta-aliquid-corrupti"
    attacker_ip = "203.0.113.42"

    first = process_request(attack_text, source_ip=attacker_ip)
    print(f"  1st request from {attacker_ip}: verdict={first['verdict']} source={first['source']} "
          f"sampled_for_async_review={first['sampled_for_async_review']}")

    review = async_review_pass_request(first["decoded_text"], source_ip=attacker_ip)
    print(f"  async review: score={review['score']:.4f} flagged={review['flagged']} blocked_ip={review['blocked_ip']}")

    second = process_request(attack_text, source_ip=attacker_ip)
    print(f"  2nd request from {attacker_ip}: verdict={second['verdict']} source={second['source']}")