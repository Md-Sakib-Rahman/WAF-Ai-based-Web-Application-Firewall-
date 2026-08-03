"""
Rulebook B — medium-confidence signatures.

Design intent:
    Patterns that are strongly attack-shaped but can plausibly collide
    with benign traffic often enough that an immediate BLOCK is too
    risky. A match here routes to XGBoost (UNCERTAIN_B), it does not
    block on its own.

    If evaluation shows a rule here has near-zero FP, it's a candidate
    to PROMOTE to rulebook_a. If it has a high FP rate, it's a candidate
    to DEMOTE to rulebook_c.
"""

RULES = [
    # --- SQL injection -----------------------------------------------
    {
        "id": "B-SQLI-001",
        "pattern": r"\b(or|and)\b\s*\"?\d+\"?\s*=\s*\"?\d+\"?",
        "category": "sqli",
        "note": "Generic (OR|AND) tautology, quoted or bare digits; broadened after srbh_test showed AND-\"1\"=\"1\" variants being missed.",
    },
    {
        "id": "B-SQLI-002",
        "pattern": r"\bunion\b",
        "category": "sqli",
        "note": "Bare UNION keyword without SELECT; broader net than A-SQLI-001.",
    },
    {
        "id": "B-SQLI-003",
        "pattern": r"\bselect\b.+\bfrom\b",
        "category": "sqli",
        "note": "SELECT ... FROM shape; could theoretically appear in free-text fields.",
    },
    {
        "id": "B-SQLI-004",
        "pattern": r"benchmark\s*\(",
        "category": "sqli",
        "note": "MySQL time-based blind SQLi probe.",
    },
    {
        "id": "B-SQLI-005",
        "pattern": r"sleep\s*\(\s*\d+\s*\)",
        "category": "sqli",
        "note": "Time-based blind SQLi probe; generic enough to collide with unrelated text.",
    },
    {
        "id": "B-SQLI-006",
        "pattern": r"--\s+",
        "category": "sqli",
        "note": "Inline SQL comment marker mid-request (not anchored to end of string, unlike C-SQLI-004).",
    },

    # --- XSS -----------------------------------------------------------
    {
        "id": "B-XSS-001",
        "pattern": r"<iframe[^>]*>",
        "category": "xss",
        "note": "Iframe injection; legitimate CMS content could rarely include raw iframes.",
    },
    {
        "id": "B-XSS-002",
        "pattern": r"document\.cookie",
        "category": "xss",
        "note": "Cookie-theft payload marker; could appear in legitimate JS snippets pasted by users.",
    },
    {
        "id": "B-XSS-003",
        "pattern": r"string\.fromcharcode",
        "category": "xss",
        "note": "Obfuscation technique to smuggle script content past naive filters.",
    },
    {
        "id": "B-XSS-004",
        "pattern": r"<[a-z]+[^>]*\son\w+\s*=",
        "category": "xss",
        "note": "Any tag with an inline event handler attribute; broader than rulebook A's specific tags.",
    },

    # --- Path traversal --------------------------------------------------
    {
        "id": "B-PATH-001",
        "pattern": r"\.\.%2f",
        "category": "path_traversal",
        "note": "Mixed encoded/literal traversal segment.",
    },
    {
        "id": "B-PATH-002",
        "pattern": r"\.\.\\",
        "category": "path_traversal",
        "note": "Windows-style traversal separator.",
    },
    {
        "id": "B-PATH-003",
        "pattern": r"file:///",
        "category": "path_traversal",
        "note": "file:// URI scheme, used for local file inclusion probes.",
    },
    {
        "id": "B-PATH-004",
        "pattern": r"/proc/self/environ",
        "category": "path_traversal",
        "note": "Linux process environment read, used to leak env vars or inject via User-Agent.",
    },

    # --- Command injection ------------------------------------------------
    {
        "id": "B-CMD-001",
        "pattern": r"\|\s*nc\s+",
        "category": "cmd_injection",
        "note": "Netcat piping, often used for reverse shells.",
    },
    {
        "id": "B-CMD-002",
        "pattern": r"\bcurl\b\s+https?://",
        "category": "cmd_injection",
        "note": "Remote payload fetch via curl; could collide with benign text mentioning curl commands.",
    },
    {
        "id": "B-CMD-003",
        "pattern": r"\bsystem\s*\(",
        "category": "cmd_injection",
        "note": "system() call injection; also a common legitimate function name in prose/code samples.",
    },

    # --- Added after reviewing srbh_test.csv misses (post-decode) ---------
    {
        "id": "B-RESP-001",
        "pattern": r"[\r\n]",
        "category": "response_splitting",
        "note": "Any embedded CR or LF character in decoded request text — a single-line HTTP request should "
                "never contain one. Broadened from requiring a CRLF/LFCR pair, since srbh_test showed bare-LF "
                "response-splitting attempts (e.g. 'any?\\nSet-cookie:...').",
    },
    {
        "id": "B-RFI-001",
        "pattern": r"=\s*(https?:)?//[\w.\-]+/",
        "category": "rfi",
        "note": "Parameter assigned an absolute or protocol-relative external URL. Kept at medium confidence, "
                "not A, because legitimate redirect/callback/webhook params do this too (e.g. OAuth redirect_uri).",
    },
    {
        "id": "B-LFI-001",
        "pattern": r"\.\.\.+/",
        "category": "lfi",
        "note": "Three-or-more-dot traversal variant used to bypass naive '../' stripping filters.",
    },
    {
        "id": "B-CODE-001",
        "pattern": r"\$\{[0-9+\-*/\s]+\}",
        "category": "code_injection",
        "note": "Arithmetic expression inside ${...}, a PHP/template eval-injection probe pattern.",
    },
]