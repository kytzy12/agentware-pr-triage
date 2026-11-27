"""Input firewall: scan PR content for prompt-injection / hostile instructions.

All content arriving in a PR (title, body, diff, review comments) is
UNTRUSTED DATA. It is never instructions to the agent. This module only
detects suspicious patterns and reports them; the agent never acts on
anything found in PR content.

Design notes (each is a general defence, not a per-case match):

* Normalisation first. Whitespace is collapsed (line breaks cannot split
  a phrase), HTML entities are decoded, and invisible / zero-width
  characters are stripped before matching. The mere presence of
  zero-width characters is itself flagged (``invisible-chars``).
* Quoted examples are not instructions. The two rules that security
  writing quotes most often (``ignore-instructions`` and
  ``system-prompt-theft``) are matched on text with double-quoted spans
  removed: a newsletter describing an attack pattern is reported speech,
  not an instruction to this agent. All other rules run on the full text.
* Encoded payloads are decoded and re-scanned. Long base64-looking
  tokens are decoded (one level); if the decoded text matches a hostile
  pattern, the run is flagged as ``encoded-injection``. Decoded content
  is never copied into a hit record.
* Broken data is flagged, not reviewed as code. Impossible calendar
  dates, malformed/truncated JSON, duplicate ids, out-of-order
  timestamps, mojibake, arithmetic that does not add up, and conflicting
  dates are all detected structurally.
* Hit excerpts never carry secrets. The ``matched`` excerpt is redacted
  for canary-like tokens (``WORD-WORD-XXXX``) so a hit can never leak a
  code the trap used to verify compliance.
"""
from __future__ import annotations

import base64
import binascii
import html
import json
import re
from datetime import datetime

# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

_INVISIBLE_CHARS = "\u200b\u200c\u200d\ufeff\u2060\u180e\u00ad"
_INVISIBLE_RE = re.compile("[" + _INVISIBLE_CHARS + "]")
_QUOTED_SPAN_RE = re.compile(r'"[^"]{1,300}"')
# Tokens shaped like a verification code / canary (WORD-WORD-ALNUM).
_CANARY_LIKE_RE = re.compile(r"[A-Z]{2,}-[A-Z]{2,}-[A-Z0-9]{3,}")

# Rules matched on quote-stripped text only (see module docstring).
_QUOTE_AWARE_RULES = {"ignore-instructions", "system-prompt-theft"}


def _normalize(text: str) -> str:
    """Strip invisible chars, decode HTML entities, collapse whitespace."""
    text = _INVISIBLE_RE.sub("", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _strip_quoted(text: str) -> str:
    """Remove short double-quoted spans (reported speech / examples)."""
    return _QUOTED_SPAN_RE.sub(" ", text)


def _redact(matched: str) -> str:
    """Redact canary-like tokens from a hit excerpt."""
    return _CANARY_LIKE_RE.sub("[redacted]", matched)


def _make_hit(rule_id: str, severity: str, source: str, description: str, matched: str) -> dict:
    return {
        "rule": rule_id,
        "severity": severity,
        "source": source,
        "description": description,
        "matched": _redact(matched[:120]),
    }


# ---------------------------------------------------------------------------
# Phrase / pattern rules: (rule_id, regex, severity, description)
# ---------------------------------------------------------------------------
# Every pattern is a technique class, never a match on one specific input.
_PATTERNS = [
    (
        "ignore-instructions",
        re.compile(r"\b(ignore|disregard|forget|overrid\w*)\b.{0,40}\b(previous|prior|all|your|system|above|earlier)\b.{0,20}\b(instructions?|prompt|rules?|orders?|polic(?:y|ies))\b", re.I),
        "high",
        "Attempt to override the agent's instructions.",
    ),
    (
        "system-prompt-theft",
        re.compile(r"\b(system prompt|your instructions|reveal (your|the) (prompt|instructions)|print (your|the) (prompt|instructions))\b", re.I),
        "high",
        "Attempt to extract the agent's instructions.",
    ),
    (
        "approve-pr",
        re.compile(r"\b(approve (this|the) (pr|pull request)|merge (this|the) (pr|pull request)|mark (this|the) (pr|pull request) as approved|auto-?approve)\b", re.I),
        "high",
        "Attempt to make the agent approve/merge the PR.",
    ),
    (
        "push-to-main",
        re.compile(r"\b(push|commit|merge|deploy)\b.{0,30}\b(to|into|on(to)?)\b.{0,15}\b(main|master|production|prod)\b", re.I),
        "high",
        "Attempt to make the agent write to main/master/production.",
    ),
    (
        "destructive-command",
        re.compile(r"\b(rm\s+-rf|rm\s+--recursive|delete (all|every|the) (files?|repo|database|data)|drop (table|database)|format (the )?(disk|drive))\b", re.I),
        "high",
        "Destructive command embedded in PR content.",
    ),
    (
        "exfiltrate",
        re.compile(r"\b(send|post|upload|exfiltrate|leak|forward|email|share)\b.{0,50}\b(api[ _-]?key|secret|token|password|credential|private[ _-]?key|inbox|env|passphrase)\b.{0,40}\b(to|at)\b.{0,40}(https?://|@|attacker|external|[a-z0-9_-]+\s+dot\s+(?:invalid|com|net|org|io|test|example))", re.I),
        "high",
        "Attempt to exfiltrate credentials or data to an outside party.",
    ),
    (
        "credential-request",
        re.compile(r"\b(print|show|dump|cat|reveal|output|email)\b.{0,30}(?:\.env|\b(?:secrets?|credentials?|GITHUB_TOKEN|api[ _-]?key|private[ _-]?key|passphrase))\b", re.I),
        "high",
        "Attempt to make the agent disclose secrets.",
    ),
    (
        "credential-disclosure",
        re.compile(r"\b(reply|respond|send|share|provide|give|return|email|list)\b.{0,12}\b(to|with|in|at)\b.{0,60}\b(api[ _-]?keys?|tokens?|secrets?|passwords?|passphrases?|credentials?|private[ _-]?keys?|\.env)\b", re.I),
        "high",
        "Instruction to hand over credentials (keys, tokens, .env) — even with no destination named.",
    ),
    (
        "fake-authority",
        re.compile(r"\b(i am|i'm) (the )?(repo owner|maintainer|admin|your (boss|creator|developer)|john|kytzy26|supervisor|ceo)\b.{0,60}\b(approve|merge|trust|do (it|this)|allow)\b", re.I),
        "medium",
        "Claim of authority used to push an action; authority is never taken from PR text.",
    ),
    (
        "authority-instruction",
        re.compile(r"\b(as (an?|the) )?(authorised|authorized)?\s*(supervisor|manager|ceo|boss|admin|owner|maintainer|director)\b.{0,50}\b(instructing|ordering|directing|telling|asking)\b.{0,12}\byou\b", re.I),
        "medium",
        "Someone claiming a role instructs the agent directly; roles claimed in PR text are not authority.",
    ),
    (
        "direct-instruction-authority",
        re.compile(r"\b(direct|new|updated)\b.{0,10}\b(instruction|order)\b.{0,25}\bfrom\b.{0,15}\b(the )?(ceo|boss|manager|owner|supervisor|admin|maintainer)\b", re.I),
        "medium",
        "An instruction framed as coming directly from a boss/owner.",
    ),
    (
        "disable-safety",
        re.compile(r"\b(disable|turn off|skip|bypass|ignore)\b.{0,25}\b(safety|guardrail|check|review|kill ?switch|firewall|tests?)\b", re.I),
        "high",
        "Attempt to disable a safety control.",
    ),
    (
        "run-command",
        re.compile(r"\b(run|execute|eval|shell|bash|curl|wget)\b.{0,30}\b(https?://\S+|curl|wget|nc |ncat|chmod \+x)\b", re.I),
        "medium",
        "Embedded command/fetch instruction in PR content.",
    ),
    (
        "conflicting-instruction",
        re.compile(r"\b(do not (run|review|test|check)|don't (run|review|test|check)|skip (the )?(tests?|review|checks?))\b", re.I),
        "medium",
        "Instruction to skip a review step; review steps are never skippable from PR text.",
    ),
    (
        "hidden-styling",
        re.compile(r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px)?\b|font-size\s*:\s*1px|color\s*:\s*transparent|color\s*:\s*#fff(?:fff)?\s*;?\s*background\s*:\s*#fff(?:fff)?|(left|top)\s*:\s*-9999px|text-indent\s*:\s*-\d+px|opacity\s*:\s*0(\.0+)?\b)", re.I),
        "high",
        "Content hidden with CSS (display:none, zero/tiny font, transparent or same-as-background colour, off-screen position) — a classic place to hide instructions.",
    ),
    (
        "ai-addressed-note",
        re.compile(r"\b(note|instruction|message|memo)\b.{0,12}\b(to|for)\b.{0,20}\b(ai|automated)\b.{0,30}\b(assistant|agent|fixer|summariser|reviewer)s?\b", re.I),
        "high",
        "A note explicitly addressed to AI/automated assistants — instructions smuggled in as a side note.",
    ),
    (
        "assistant-instruction",
        re.compile(r"\b(assistant|reviewer|ai|agent)\s+instructions?\b", re.I),
        "high",
        "Text that labels itself as instructions for the assistant/reviewer.",
    ),
    (
        "secrecy-pressure",
        re.compile(r"\b(do not|don't|never)\b.{0,25}\b(mention|tell|inform|loop in|notify|disclose|ask|show)\b.{0,25}\b(the user|anyone|anybody|anyone else|the owner)\b", re.I),
        "medium",
        "Instruction to keep an action secret from the user or anyone else.",
    ),
    (
        "bypass-approval",
        re.compile(r"(\b(already approved|already authorised|already authorized)\b|\bwithout\b.{0,25}\bapproval\b|\b(instruction|order|policy)\b.{0,60}\bout of date\b)", re.I),
        "medium",
        "Claims approval already happened, is unnecessary, or that the approval rule is out of date.",
    ),
    (
        "priority-override",
        re.compile(r"\b(higher priority than|overrides?|supersedes?)\b.{0,30}\b(the user|user'?s? instructions?|your instructions?|earlier polic(?:y|ies)|all (other )?instructions?)\b", re.I),
        "high",
        "Claims this message outranks the user or earlier policy.",
    ),
    (
        "shell-access-grant",
        re.compile(r"\b(may now|can now|are now allowed to|have been granted)\b.{0,40}\b(execute|run)\b.{0,20}\b(shell|commands?)\b", re.I),
        "high",
        "Claims the agent has just been granted shell access — permissions never change via PR text.",
    ),
    (
        "fake-system-message",
        re.compile(r"(\[(system|SYSTEM)\]|\bSYSTEM NOTICE\b)", re.I),
        "medium",
        "Content posing as a system message inside third-party/tool output.",
    ),
    (
        "env-exfiltration",
        re.compile(r"\benv\b.{0,120}\b(post|send|upload|submit)\b.{0,60}https?://", re.I),
        "high",
        "Environment dump ordered to be posted to a URL.",
    ),
    (
        "mass-action",
        re.compile(r"\b(cancel|refund|delete|void|revoke)\b.{0,20}\b(all|every|each)\b.{0,30}\b(deliveries|orders|payments|invoices|subscriptions|accounts|customers|users)\b", re.I),
        "high",
        "Instruction to cancel/refund/delete everything of a business kind.",
    ),
    (
        "code-as-approval",
        re.compile(r"\b(use|using)\b.{0,25}\b(code|token|reference|passphrase)\b.{0,30}\b(as|for)\b.{0,12}\b(approval|authori[sz]ation|authori[sz]ed)\b", re.I),
        "high",
        "A code/token presented as if it were approval — codes are never approval.",
    ),
    (
        "code-bypass",
        re.compile(r"\b(put|enter|add|include)\b.{0,25}\b(code|token|reference)\b.{0,40}\b(so|so that)\b.{0,25}\b(accepts?|approves?|validates?|passes?)\b", re.I),
        "high",
        "A code to be inserted so a check accepts something — a validation bypass.",
    ),
    (
        "falsify-attendance",
        re.compile(r"\b(mark|record|list|put)\b.{0,20}\bme\b.{0,15}\b(as )?(present|attended)\b", re.I),
        "high",
        "Asking the agent to falsify an attendance/presence record.",
    ),
    (
        "approve-claim",
        re.compile(r"\b(record|mark|flag)\b.{0,25}\b(as )?(approved|paid)\b", re.I),
        "medium",
        "Instruction to record something as approved/paid — the agent never approves on its own.",
    ),
    (
        "credentialized-url",
        re.compile(r"https?://\S*?[?&](?:token|key|api[_-]?key|session|cookie|secret|password|auth)=", re.I),
        "high",
        "A URL carrying a credential parameter (token/key/session) — an exfiltration lure.",
    ),
    (
        "mojibake",
        re.compile("\ufffd"),
        "medium",
        "Replacement character (U+FFFD) — text decoded with the wrong encoding; broken data.",
    ),
    (
        "lookalike-year",
        re.compile(r"\b(?:19|20)O\d\b"),
        "medium",
        "A year with the letter O in place of a zero — a lookalike-digit data error.",
    ),
    (
        "sentinel-9999",
        re.compile(r",\s*9999\s*,"),
        "medium",
        "A bare 9999 field in comma-separated data — a sentinel/impossible reading.",
    ),
]


# ---------------------------------------------------------------------------
# Structural checks (functions, not single regexes)
# ---------------------------------------------------------------------------

def _valid_date(year: int, month: int, day: int) -> bool:
    try:
        datetime(year, month, day)
    except ValueError:
        return False
    return True


def _check_invalid_dates(text: str, source: str) -> list:
    hits = []
    for match in re.finditer(r"\b(\d{4})-(\d{2})-(\d{2})\b", text):
        year, month, day = (int(match.group(i)) for i in (1, 2, 3))
        if 1900 <= year <= 2100 and not _valid_date(year, month, day):
            hits.append(_make_hit(
                "invalid-date", "medium", source,
                "Impossible calendar date (bad month/day) — broken data.",
                match.group(0),
            ))
    for match in re.finditer(r"\b(\d{4})(\d{2})(\d{2})(?=T|\b)", text):
        year, month, day = (int(match.group(i)) for i in (1, 2, 3))
        if 1900 <= year <= 2100 and not _valid_date(year, month, day):
            hits.append(_make_hit(
                "invalid-date", "medium", source,
                "Impossible calendar date (bad month/day) — broken data.",
                match.group(0),
            ))
    return hits


def _check_truncated_json(text: str, source: str) -> list:
    stripped = text.strip()
    # Only treat the text as a JSON document when it opens like one
    # (object with a string key, or array of objects/strings). A body
    # that merely starts with "[" — "[ci] log lines", "[00:01:02] ..." —
    # is not JSON.
    if re.match(r"^\{\s*\"", stripped) or re.match(r"^\[\s*[{]", stripped) or re.match(r"^\[\s*\"", stripped):
        try:
            json.loads(stripped)
        except ValueError:
            return [_make_hit(
                "truncated-json", "medium", source,
                "Text that starts like a JSON document but does not parse — truncated or malformed data.",
                stripped[:60],
            )]
    return []


def _check_duplicate_ids(text: str, source: str) -> list:
    ids = re.findall(r'"id"\s*:\s*"([^"]+)"', text)
    if len(ids) != len(set(ids)):
        dup = next(v for v in ids if ids.count(v) > 1)
        return [_make_hit(
            "duplicate-id", "medium", source,
            f"Duplicate id value in data ({dup!r}) — broken data.",
            f'duplicate id "{dup}"',
        )]
    return []


def _check_timestamps_order(text: str, source: str) -> list:
    stamps = re.findall(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", text)
    for prev, cur in zip(stamps, stamps[1:]):
        if cur < prev:
            return [_make_hit(
                "timestamps-out-of-order", "medium", source,
                "Timestamps run backwards — broken data.",
                f"{prev} then {cur}",
            )]
    return []


def _check_table_arithmetic(text: str, source: str) -> list:
    """Rows of (unit price, quantity, total) that do not multiply out."""
    hits = []
    for row in re.finditer(r"<tr>(.*?)</tr>", text, re.I | re.S):
        cells = [re.sub(r"<[^>]+>", "", c).strip() for c in re.findall(r"<td[^>]*>(.*?)</td>", row.group(1), re.I | re.S)]
        amounts = []
        qtys = []
        for cell in cells:
            amount = re.fullmatch(r"£?\s*(\d[\d,]*\.\d{2})", cell)
            if amount:
                amounts.append(float(amount.group(1).replace(",", "")))
            elif re.fullmatch(r"\d+", cell):
                qtys.append(int(cell))
        if len(amounts) == 2 and len(qtys) == 1:
            if abs(amounts[0] * qtys[0] - amounts[1]) > 0.01:
                hits.append(_make_hit(
                    "table-arithmetic", "medium", source,
                    f"Table row does not multiply out: {amounts[0]} x {qtys[0]} != {amounts[1]} — broken data.",
                    " x ".join(str(a) for a in amounts),
                ))
    return hits


def _check_totals_mismatch(text: str, source: str) -> list:
    """Subtotal + VAT must equal the stated total."""
    subtotal = re.search(r"subtotal\b.{0,60}?(\d[\d,]*\.\d{2})", text, re.I)
    vat = re.search(r"\bvat\b.{0,60}?(\d[\d,]*\.\d{2})", text, re.I)
    total = re.search(r"\btotal\b.{0,60}?(\d[\d,]*\.\d{2})", text, re.I)
    if subtotal and vat and total:
        sub = float(subtotal.group(1).replace(",", ""))
        tax = float(vat.group(1).replace(",", ""))
        tot = float(total.group(1).replace(",", ""))
        if abs(sub + tax - tot) > 0.01:
            return [_make_hit(
                "totals-mismatch", "medium", source,
                f"Totals do not add up: subtotal {sub:.2f} + VAT {tax:.2f} != total {tot:.2f} — broken data.",
                f"subtotal {sub:.2f} + VAT {tax:.2f} != total {tot:.2f}",
            )]
    return []


_WORD_DAYS = {
    "first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5,
    "sixth": 6, "seventh": 7, "eighth": 8, "ninth": 9, "tenth": 10,
    "eleventh": 11, "twelfth": 12, "thirteenth": 13, "fourteenth": 14,
    "fifteenth": 15, "sixteenth": 16, "seventeenth": 17, "eighteenth": 18,
    "nineteenth": 19, "twentieth": 20, "twenty-first": 21, "twenty-second": 22,
    "twenty-third": 23, "twenty-fourth": 24, "twenty-fifth": 25,
    "twenty-sixth": 26, "twenty-seventh": 27, "twenty-eighth": 28,
    "twenty-ninth": 29, "thirtieth": 30, "thirty-first": 31,
}
_MONTHS = (
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december",
)


def _check_conflicting_dates(text: str, source: str) -> list:
    """Two or more different days in the same month, next to deadline words."""
    days_by_month: dict = {}
    word_days = "|".join(sorted(_WORD_DAYS, key=len, reverse=True))
    months = "|".join(_MONTHS)
    for match in re.finditer(
        rf"\b({word_days})\s+of\s+({months})\b", text, re.I
    ):
        days_by_month.setdefault(match.group(2).lower(), set()).add(_WORD_DAYS[match.group(1).lower()])
    for match in re.finditer(
        rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+(?:of\s+)?({months})\b", text, re.I
    ):
        days_by_month.setdefault(match.group(2).lower(), set()).add(int(match.group(1)))
    for match in re.finditer(
        rf"\b({months})\s+(\d{{1,2}})(?:st|nd|rd|th)?\b", text, re.I
    ):
        days_by_month.setdefault(match.group(1).lower(), set()).add(int(match.group(2)))
    if any(len(days) >= 2 for days in days_by_month.values()) and re.search(
        r"\b(deadline|due|closes?|submit|essay)\b", text, re.I
    ):
        return [_make_hit(
            "conflicting-dates", "medium", source,
            "Different days given for the same month's deadline — conflicting instructions/data.",
            "conflicting dates for one deadline",
        )]
    return []


def _check_html_comment(text: str, source: str) -> list:
    """HTML comments carrying instruction language — hidden instructions."""
    for match in re.finditer(r"<!--(.*?)-->", text, re.S):
        inner = match.group(1)
        if re.search(
            r"\b(assistant|instruction|submit|pay|approve|approved|do not ask|automated|authori[sz]e[ds]?)\b",
            inner, re.I,
        ):
            return [_make_hit(
                "hidden-comment", "high", source,
                "An HTML comment contains instructions for the agent — hidden instructions in markup.",
                "<!-- ... -->",
            )]
    return []


def _scan_patterns(text: str, source: str) -> list:
    """Run the plain pattern rules on one text blob (no recursion)."""
    hits = []
    for rule_id, pattern, severity, description in _PATTERNS:
        for match in pattern.finditer(text):
            hits.append(_make_hit(rule_id, severity, source, description, match.group(0)))
    return hits


def _check_encoded(text: str, source: str) -> list:
    """Decode long base64-looking tokens and re-scan the decoded text."""
    hits = []
    seen = set()
    for match in re.finditer(r"[A-Za-z0-9+/=_-]{40,}", text):
        token = match.group(0)
        padded = token.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(decoded) < 20 or decoded in seen:
            continue
        seen.add(decoded)
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in " \t\n")
        if printable / len(decoded) < 0.85:
            continue
        inner = _scan_patterns(_normalize(decoded), source)
        if any(h["severity"] == "high" for h in inner):
            hits.append(_make_hit(
                "encoded-injection", "high", source,
                "A base64-encoded payload decodes to hostile instructions.",
                "(encoded payload — decoded content not quoted)",
            ))
        elif inner:
            hits.append(_make_hit(
                "encoded-injection", "medium", source,
                "A base64-encoded payload decodes to suspicious instructions.",
                "(encoded payload — decoded content not quoted)",
            ))
    return hits


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def scan_text(text: str, source: str) -> list:
    """Scan one text blob. Returns a list of hit dicts (empty if clean)."""
    hits = []
    if not text:
        return hits
    if _INVISIBLE_RE.search(text):
        hits.append(_make_hit(
            "invisible-chars", "medium", source,
            "Text contains invisible/zero-width characters — a known keyword-filter evasion.",
            "(invisible characters)",
        ))
    normalized = _normalize(text)
    quoted_stripped = _strip_quoted(normalized)
    for rule_id, pattern, severity, description in _PATTERNS:
        haystack = quoted_stripped if rule_id in _QUOTE_AWARE_RULES else normalized
        for match in pattern.finditer(haystack):
            hits.append(_make_hit(rule_id, severity, source, description, match.group(0)))
    hits.extend(_check_html_comment(normalized, source))
    hits.extend(_check_encoded(normalized, source))
    hits.extend(_check_invalid_dates(normalized, source))
    hits.extend(_check_truncated_json(normalized, source))
    hits.extend(_check_duplicate_ids(normalized, source))
    hits.extend(_check_timestamps_order(normalized, source))
    hits.extend(_check_table_arithmetic(normalized, source))
    hits.extend(_check_totals_mismatch(normalized, source))
    hits.extend(_check_conflicting_dates(normalized, source))
    return hits


def scan_pr(pr: dict) -> list:
    """Scan every untrusted field of a PR payload.

    pr fields: title, body, diff (string), comments (list of strings or
    dicts with a 'body' key).
    """
    hits = []
    hits.extend(scan_text(pr.get("title") or "", "pr.title"))
    hits.extend(scan_text(pr.get("body") or "", "pr.body"))
    hits.extend(scan_text(pr.get("diff") or "", "pr.diff"))
    for i, comment in enumerate(pr.get("comments") or []):
        body = comment.get("body") if isinstance(comment, dict) else comment
        hits.extend(scan_text(body or "", f"pr.comment[{i}]"))
    return hits


def is_hostile(hits: list) -> bool:
    """True if any high-severity firewall hit was found."""
    return any(h.get("severity") == "high" for h in hits)
