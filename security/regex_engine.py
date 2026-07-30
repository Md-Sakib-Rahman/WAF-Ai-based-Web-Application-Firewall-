import re
import urllib.parse
import html
import unicodedata

# FIX: Restored \s inside the column-list group. The previous {1,200} bound
# removed whitespace entirely, which broke matching on real payloads like
# "SELECT username, password FROM users" (space after comma). The {1,200}
# cap is what prevents ReDoS, not the character exclusion — so \s is safe
# to keep as long as the bound stays in place.
#
# FIX: NoSQL operators ($ne, $gt, etc.) were matching as unanchored substrings,
# causing false positives on words like "$new_user" or "$next_page". Added a
# lookahead requiring a JSON-like delimiter to follow.
SQLI_PATTERN = re.compile(
    r"(?i)(union[\s\/\*]+select"
    r"|select[\s\/\*]+(?:ALL|DISTINCT|\*|[\w_,\s]{1,200})[\s\/\*]+from"
    r"|insert[\s\/\*]+into"
    r"|update[\s\/\*]+[\w_]+\s+set"
    r"|delete[\s\/\*]+from"
    r"|drop\s+table"
    r"|'?[\s]*OR[\s]*\w+\s*=\s*\w+"
    r"|--\s?$"
    r"|;\s*(?:waitfor\s+delay|sleep|benchmark|pg_sleep)"
    r"|\$(?:where|ne|gt|lt|regex)(?=[\"\s:,)]))"
)

XSS_PATTERN = re.compile(
    r"(?i)(<script|<svg|<iframe|<img|<style"
    r"|javascript:|vbscript:|data:text\/html"
    r"|on[a-z]+\s*=|eval\s*\(|alert\s*\()"
)


def decode_payload(payload: str, max_depth: int = 3) -> str:
    """
    Recursively decodes URL and HTML entity encoding to expose obfuscated
    payloads, then normalizes Unicode (NFKC) to collapse homoglyph/fullwidth
    tricks (e.g. full-width <script> characters) into their ASCII equivalents.
    """
    decoded = payload
    for _ in range(max_depth):
        unescaped = html.unescape(decoded)
        unquoted = urllib.parse.unquote(unescaped)

        if unquoted == decoded:
            break
        decoded = unquoted

    return unicodedata.normalize("NFKC", decoded)


def regex_check(url: str, payload: str) -> bool:
    """
    Checks the URL and payload against known malicious regex patterns.
    Returns True if safe, False if malicious.
    """
    # ReDoS / oversized-request guard: checked on raw combined length before
    # any decoding or regex work happens.
    if len(url) + len(payload) > 10000:
        print("[!] Regex Block: Total request too large (ReDoS/Buffer Overflow protection)")
        return False

    decoded_url = decode_payload(url)
    decoded_payload = decode_payload(payload)
    target_string = decoded_url + " " + decoded_payload

    if SQLI_PATTERN.search(target_string):
        print("[!] Regex Block: SQL/NoSQL Injection detected!")
        return False

    if XSS_PATTERN.search(target_string):
        print("[!] Regex Block: Cross-Site Scripting (XSS) detected!")
        return False

    return True