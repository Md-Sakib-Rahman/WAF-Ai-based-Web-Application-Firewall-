"""
Phase A deliverable: regex routing layer.

Decides, for a given request text, which of four verdicts it gets:

    BLOCK        - matched rulebook A (high confidence, act immediately)
    UNCERTAIN_B  - matched rulebook B (medium confidence, send to XGBoost)
    UNCERTAIN_C  - matched rulebook C (weak signal, send to XGBoost)
    PASS         - matched nothing

Rulebook A is checked first and short-circuits: if a request is
confidently an attack, there's no reason to keep evaluating weaker
rulebooks. Same logic for B before C.

This module is intentionally the ONLY place that knows about the
rulebook precedence order (A > B > C). Downstream code (waf_pipeline.py
in Phase B) should call route_request() and not reach into the
rulebooks directly.
"""

import re

from security.rulebooks import rulebook_a, rulebook_b, rulebook_c


def _compile_rules(rules):
    """Pre-compile a rulebook's patterns once at import time.

    Returns a list of (rule_id, compiled_pattern, category) tuples.
    Compiling once here avoids re-compiling the same regex on every
    single request, which matters once this is on a hot path.
    """
    compiled = []
    for rule in rules:
        compiled.append(
            (rule["id"], re.compile(rule["pattern"], re.IGNORECASE), rule["category"])
        )
    return compiled


_COMPILED_A = _compile_rules(rulebook_a.RULES)
_COMPILED_B = _compile_rules(rulebook_b.RULES)
_COMPILED_C = _compile_rules(rulebook_c.RULES)


def _find_matches(text, compiled_rules):
    """Return every rule in compiled_rules that matches text.

    Deliberately does NOT stop at the first match — Phase C's
    clustering/logging benefits from knowing every rule that fired,
    not just the first one, when a request is later reviewed.
    """
    matches = []
    for rule_id, pattern, category in compiled_rules:
        if pattern.search(text):
            matches.append({"rule_id": rule_id, "category": category})
    return matches


def route_request(text):
    """Classify a single request body/query string.

    Args:
        text: the raw request text to evaluate (e.g. decoded query
            string, POST body, or a normalized combination — that
            normalization decision belongs to whatever calls this,
            not to this module).

    Returns:
        dict with keys:
            verdict   - "BLOCK" | "UNCERTAIN_B" | "UNCERTAIN_C" | "PASS"
            rulebook  - "A" | "B" | "C" | None
            matches   - list of {"rule_id", "category"} dicts that fired
    """
    if text is None:
        text = ""

    a_matches = _find_matches(text, _COMPILED_A)
    if a_matches:
        return {"verdict": "BLOCK", "rulebook": "A", "matches": a_matches}

    b_matches = _find_matches(text, _COMPILED_B)
    if b_matches:
        return {"verdict": "UNCERTAIN_B", "rulebook": "B", "matches": b_matches}

    c_matches = _find_matches(text, _COMPILED_C)
    if c_matches:
        return {"verdict": "UNCERTAIN_C", "rulebook": "C", "matches": c_matches}

    return {"verdict": "PASS", "rulebook": None, "matches": []}


if __name__ == "__main__":
    # Quick manual sanity check — not a substitute for the eval script.
    samples = [
        "username=admin&password=hunter2",
        "id=1 UNION SELECT username, password FROM users",
        "comment=<script>alert(document.cookie)</script>",
        "file=../../../etc/passwd",
        "search=O'Brien's Pub",
    ]
    for s in samples:
        print(f"{s!r:70} -> {route_request(s)}")
