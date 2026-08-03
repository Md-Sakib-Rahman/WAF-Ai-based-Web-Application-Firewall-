"""
Rulebook C — weak / low-confidence signals.

Design intent:
    These are single-character or very generic markers that, on their
    own, are nowhere near enough to act on. They exist purely to widen
    the net that gets sampled through XGBoost (UNCERTAIN_C) instead of
    silently PASS-ing. Expect a much higher hit rate on benign traffic
    than rulebooks A/B — that's by design, not a bug, since the false-
    positive cost here is "one extra model inference", not "a block".
"""

RULES = [
    # --- SQL injection -----------------------------------------------
    {
        "id": "C-SQLI-001",
        "pattern": r"'",
        "category": "sqli",
        "note": "Bare single quote — extremely common false-positive source (names like O'Brien).",
    },
    {
        "id": "C-SQLI-002",
        "pattern": r"%27",
        "category": "sqli",
        "note": "URL-encoded single quote.",
    },
    {
        "id": "C-SQLI-003",
        "pattern": r"\band\b\s+\d+\s*=\s*\d+",
        "category": "sqli",
        "note": "Weaker cousin of B-SQLI-001, using AND instead of OR.",
    },
    {
        "id": "C-SQLI-004",
        "pattern": r"--\s*$",
        "category": "sqli",
        "note": "Trailing SQL comment marker at end of a field value.",
    },

    # --- Added after reviewing srbh_test.csv misses (post-decode) ---------
    {
        "id": "C-SQLI-005",
        "pattern": r"\bsleep\b\s+\d+",
        "category": "sqli",
        "note": "Time-based blind SQLi without parens (e.g. 'sleep 15'); weak on its own since 'sleep' is an "
                "ordinary English word, hence kept in C rather than B.",
    },
    {
        "id": "C-GENERIC-001",
        "pattern": r"\bnull\b",
        "category": "input_data_manipulation",
        "note": "Stray literal NULL token appearing mid-path/param; seen in srbh_test as a fuzzer null-handling "
                "probe. Very weak — 'null' appears in plenty of legitimate JSON/form values.",
    },
    {
        "id": "C-RESP-001",
        "pattern": r"%0a|%0d",
        "category": "response_splitting",
        "note": "Encoded CRLF fallback for cases where the caller did NOT url-decode before routing "
                "(route_request() is decode-agnostic by design). If the pipeline decodes upstream as it should, "
                "B-RESP-001 is the rule that actually fires; this is a defense-in-depth backstop.",
    },

    # --- XSS -----------------------------------------------------------
    {
        "id": "C-XSS-001",
        "pattern": r"<|>",
        "category": "xss",
        "note": "Bare angle bracket — very weak, common in casual text and markdown-like input.",
    },
    {
        "id": "C-XSS-002",
        "pattern": r"alert\s*\(",
        "category": "xss",
        "note": "alert( call, often used in PoC XSS payloads but also legitimate JS snippets.",
    },
    {
        "id": "C-XSS-003",
        "pattern": r"on\w+\s*=",
        "category": "xss",
        "note": "Any attribute-looking on*= token, without requiring a surrounding tag.",
    },

    # --- Path traversal --------------------------------------------------
    {
        "id": "C-PATH-001",
        "pattern": r"\.\./",
        "category": "path_traversal",
        "note": "Single traversal segment — could appear in legitimate relative paths.",
    },
    {
        "id": "C-PATH-002",
        "pattern": r"%2e%2e",
        "category": "path_traversal",
        "note": "URL-encoded dot-dot without a following slash.",
    },

    # --- Command injection ------------------------------------------------
    {
        "id": "C-CMD-001",
        "pattern": r";",
        "category": "cmd_injection",
        "note": "Bare semicolon — extremely weak, common in normal text/JSON payloads.",
    },
    {
        "id": "C-CMD-002",
        "pattern": r"\|",
        "category": "cmd_injection",
        "note": "Bare pipe character.",
    },
    {
        "id": "C-CMD-003",
        "pattern": r"`",
        "category": "cmd_injection",
        "note": "Bare backtick.",
    },
    {
        "id": "C-CMD-004",
        "pattern": r"\$\(",
        "category": "cmd_injection",
        "note": "Command substitution opener without requiring a closing paren/content.",
    },
]