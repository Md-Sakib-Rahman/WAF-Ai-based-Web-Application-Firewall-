"""
Rulebook A — high-confidence signatures.

Design intent (per implementation plan, Phase A):
    These patterns must have near-zero false-positive rate against benign
    traffic. If a rule here fires on legitimate SR-BH traffic during
    evaluation, DEMOTE it to rulebook_b, don't tune the regex to "fix" it.

    A match here means immediate BLOCK — no XGBoost involved. So every
    rule must be something that essentially never appears in normal
    requests: literal attack syntax, not just "suspicious characters".

Each rule:
    id       - stable identifier (used in logs, never reuse across rules)
    pattern  - raw regex string, matched case-insensitively
    category - one of: sqli, xss, path_traversal, cmd_injection
    note     - why this is considered unambiguous
"""

RULES = [
    # --- SQL injection -----------------------------------------------
    {
        "id": "A-SQLI-001",
        "pattern": r"union\s+select",
        "category": "sqli",
        "note": "Classic UNION-based extraction syntax; no benign reason to send this.",
    },
    {
        "id": "A-SQLI-002",
        "pattern": r"'\s*or\s*'?1'?\s*=\s*'?1",
        "category": "sqli",
        "note": "Canonical boolean-bypass payload ' OR '1'='1.",
    },
    {
        "id": "A-SQLI-003",
        "pattern": r";\s*drop\s+table",
        "category": "sqli",
        "note": "Destructive DDL injection attempt.",
    },
    {
        "id": "A-SQLI-004",
        "pattern": r"xp_cmdshell",
        "category": "sqli",
        "note": "MSSQL command-execution stored procedure; never legitimate in user input.",
    },
    {
        "id": "A-SQLI-005",
        "pattern": r"information_schema\.(tables|columns)",
        "category": "sqli",
        "note": "Schema-enumeration payload used to map DB structure.",
    },

    # --- XSS -----------------------------------------------------------
    {
        "id": "A-XSS-001",
        "pattern": r"<script[^>]*>",
        "category": "xss",
        "note": "Raw script tag injection.",
    },
    {
        "id": "A-XSS-002",
        "pattern": r"javascript\s*:",
        "category": "xss",
        "note": "javascript: pseudo-protocol used to trigger execution in href/src attrs.",
    },
    {
        "id": "A-XSS-003",
        "pattern": r"<img[^>]+onerror\s*=",
        "category": "xss",
        "note": "Classic onerror-based XSS payload via broken image tag.",
    },
    {
        "id": "A-XSS-004",
        "pattern": r"<svg[^>]+onload\s*=",
        "category": "xss",
        "note": "SVG onload XSS vector, common WAF-bypass favorite.",
    },

    # --- Path traversal --------------------------------------------------
    {
        "id": "A-PATH-001",
        "pattern": r"\.\./\.\./\.\./",
        "category": "path_traversal",
        "note": "Triple-nested traversal; extremely unlikely in benign paths.",
    },
    {
        "id": "A-PATH-002",
        "pattern": r"/etc/(passwd|shadow)",
        "category": "path_traversal",
        "note": "Direct reference to sensitive *nix system files (passwd or shadow).",
    },
    {
        "id": "A-PATH-003",
        "pattern": r"boot\.ini|win\.ini",
        "category": "path_traversal",
        "note": "Windows system file targets used to confirm traversal on IIS-hosted apps.",
    },
    {
        "id": "A-PATH-004",
        "pattern": r"%2e%2e%2f%2e%2e%2f",
        "category": "path_traversal",
        "note": "URL-encoded double traversal sequence.",
    },

    # --- Command injection ------------------------------------------------
    {
        "id": "A-CMD-001",
        "pattern": r";\s*rm\s+-rf\s",
        "category": "cmd_injection",
        "note": "Destructive shell command chained via semicolon.",
    },
    {
        "id": "A-CMD-002",
        "pattern": r"\|\|\s*cat\s+/etc/passwd",
        "category": "cmd_injection",
        "note": "Command chaining to read sensitive file.",
    },
    {
        "id": "A-CMD-003",
        "pattern": r"`\s*whoami\s*`",
        "category": "cmd_injection",
        "note": "Backtick command substitution, classic recon payload.",
    },
    {
        "id": "A-CMD-004",
        "pattern": r"\$\(\s*whoami\s*\)",
        "category": "cmd_injection",
        "note": "POSIX command substitution variant of the whoami probe.",
    },
    {
        "id": "A-CMD-005",
        "pattern": r"&&\s*wget\s+https?://",
        "category": "cmd_injection",
        "note": "Command chaining to pull a remote payload (staging behavior).",
    },

    # --- Added after reviewing srbh_test.csv misses (post-decode) ---------
    {
        "id": "A-SQLI-006",
        "pattern": r"extractvalue\s*\(",
        "category": "sqli",
        "note": "MySQL error-based blind SQLi via EXTRACTVALUE().",
    },
    {
        "id": "A-SQLI-007",
        "pattern": r"procedure\s+analyse\s*\(",
        "category": "sqli",
        "note": "MySQL PROCEDURE ANALYSE() error-based injection technique.",
    },
    {
        "id": "A-CODE-001",
        "pattern": r"\$\{@?print\s*\(",
        "category": "code_injection",
        "note": "PHP-style ${@print(...)} template/eval injection.",
    },
    {
        "id": "A-LFI-001",
        "pattern": r"%00",
        "category": "lfi",
        "note": "URL-encoded null byte, classic PHP null-byte truncation attack for LFI.",
    },
    {
        "id": "A-LFI-002",
        "pattern": r"/bin/(cat|sh|bash|ls)\b",
        "category": "lfi",
        "note": "Direct reference to a shell/binary path, near-zero legitimate reason to appear in a request.",
    },
    {
        "id": "A-RESP-001",
        "pattern": r"[\r\n]\s*(set-cookie|location|content-length|content-type)\s*:",
        "category": "response_splitting",
        "note": "Injected CR and/or LF followed by a spoofed HTTP header name. Broadened from CRLF-only "
                "after srbh_test showed bare-LF variants ('\\n' without '\\r') being missed.",
    },
]