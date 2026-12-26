"""Deterministic pure-Python domain, email, typosquat, and DNS auth trust verifier.

Zero LLM calls, zero paid APIs, zero external network access. Uses only the
Python standard library (``re``, ``ipaddress``, ``urllib.parse``,
``unicodedata``, ``datetime``).
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

__all__ = [
    "FREE_EMAIL_PROVIDERS",
    "DISPOSABLE_DOMAINS",
    "ROLE_ACCOUNTS",
    "SUSPICIOUS_TLDS",
    "assess_email_domain",
    "detect_typosquat",
    "evaluate_dns_auth_records",
]

# ---------------------------------------------------------------------------
# Curated static reference sets (100% offline, deterministic)
# ---------------------------------------------------------------------------

FREE_EMAIL_PROVIDERS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "yahoo.co.uk",
        "yahoo.ca",
        "yahoo.co.in",
        "yahoo.fr",
        "yahoo.de",
        "ymail.com",
        "rocketmail.com",
        "outlook.com",
        "outlook.co.uk",
        "hotmail.com",
        "hotmail.co.uk",
        "hotmail.fr",
        "hotmail.de",
        "live.com",
        "live.co.uk",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "aol.com",
        "aim.com",
        "protonmail.com",
        "protonmail.ch",
        "proton.me",
        "pm.me",
        "tutanota.com",
        "tutanota.de",
        "tuta.io",
        "tuta.com",
        "gmx.com",
        "gmx.net",
        "gmx.de",
        "web.de",
        "mail.com",
        "email.com",
        "zoho.com",
        "zohomail.com",
        "yandex.com",
        "yandex.ru",
        "mail.ru",
        "inbox.ru",
        "bk.ru",
        "list.ru",
        "fastmail.com",
        "fastmail.fm",
        "hey.com",
        "duck.com",
        "qq.com",
        "163.com",
        "126.com",
        "sina.com",
        "rediffmail.com",
        "inbox.com",
        "comcast.net",
        "att.net",
        "verizon.net",
        "sbcglobal.net",
        "bellsouth.net",
        "cox.net",
        "earthlink.net",
    }
)

# 105 common disposable / throwaway email domains.
DISPOSABLE_DOMAINS: frozenset[str] = frozenset(
    {
        "10minutemail.com",
        "10minutemail.net",
        "10minutemail.org",
        "10minmail.com",
        "10mail.org",
        "20minutemail.com",
        "33mail.com",
        "anonaddy.me",
        "bccto.me",
        "burnermail.io",
        "byom.de",
        "chacuo.net",
        "cock.li",
        "crazymailing.com",
        "deadaddress.com",
        "discard.email",
        "discardmail.com",
        "discardmail.de",
        "dispostable.com",
        "dodgeit.com",
        "dodgit.com",
        "dropmail.me",
        "emailondeck.com",
        "emailthe.net",
        "emailtmp.com",
        "emailwarden.com",
        "fakeinbox.com",
        "fakemailgenerator.com",
        "fakemail.net",
        "filzmail.com",
        "fmail.co.uk",
        "getairmail.com",
        "getnada.com",
        "getonemail.com",
        "givmail.com",
        "guerrillamail.biz",
        "guerrillamail.com",
        "guerrillamail.de",
        "guerrillamail.info",
        "guerrillamail.net",
        "guerrillamail.org",
        "guerrillamailblock.com",
        "grr.la",
        "harakirimail.com",
        "hidemail.de",
        "inboxalias.com",
        "incognitomail.com",
        "incognitomail.org",
        "jetable.org",
        "kasmail.com",
        "koszmail.pl",
        "letthemeatspam.com",
        "mail-temporaire.fr",
        "mailcatch.com",
        "maildrop.cc",
        "mailexpire.com",
        "mailforspam.com",
        "mailinator.com",
        "mailinator.net",
        "mailinator.org",
        "mailinator2.com",
        "mailinater.com",
        "mailmetrash.com",
        "mailmoat.com",
        "mailnator.com",
        "mailnesia.com",
        "mailnull.com",
        "mailsac.com",
        "mailscrap.com",
        "mailtemp.info",
        "mailtothis.com",
        "meltmail.com",
        "mintemail.com",
        "moakt.com",
        "mohmal.com",
        "mytemp.email",
        "mytrashmail.com",
        "nada.email",
        "nada.ltd",
        "no-spam.ws",
        "nospamfor.us",
        "nowmymail.com",
        "oneoffemail.com",
        "owlpic.com",
        "pokemail.net",
        "sharklasers.com",
        "shitmail.me",
        "shortmail.net",
        "sneakemail.com",
        "spam4.me",
        "spamavert.com",
        "spambog.com",
        "spambox.us",
        "spamdecoy.net",
        "spamex.com",
        "spamfree24.org",
        "spamgourmet.com",
        "spamhereplease.com",
        "spaml.com",
        "spamspot.com",
        "temp-mail.io",
        "temp-mail.org",
        "temp-mail.ru",
        "tempail.com",
        "tempemail.net",
        "tempinbox.com",
        "tempmail.com",
        "tempmail.de",
        "tempmail.dev",
        "tempmail.net",
        "tempmail.plus",
        "tempmailaddress.com",
        "tempmailer.com",
        "tempmailo.com",
        "tempomail.fr",
        "temporary-mail.net",
        "temporaryemail.net",
        "temporaryinbox.com",
        "throwaway.email",
        "throwawaymail.com",
        "tmpmail.net",
        "tmpmail.org",
        "trash-mail.com",
        "trashmail.at",
        "trashmail.com",
        "trashmail.de",
        "trashmail.io",
        "trashmail.me",
        "trashmail.net",
        "trashmail.org",
        "trashmail.ws",
        "tmail.ws",
        "wegwerfmail.de",
        "yopmail.com",
        "yopmail.fr",
        "yopmail.net",
        "zomg.info",
    }
)

ROLE_ACCOUNTS: frozenset[str] = frozenset(
    {
        "abuse",
        "account",
        "accounts",
        "admin",
        "administrator",
        "alerts",
        "all",
        "billing",
        "careers",
        "compliance",
        "contact",
        "contactus",
        "customer-service",
        "customerservice",
        "devnull",
        "do-not-reply",
        "donotreply",
        "enquiries",
        "feedback",
        "finance",
        "general",
        "hello",
        "help",
        "helpdesk",
        "hostmaster",
        "hr",
        "info",
        "inquiries",
        "jobs",
        "legal",
        "mail",
        "mailer-daemon",
        "marketing",
        "media",
        "news",
        "newsletter",
        "no-reply",
        "noreply",
        "notifications",
        "office",
        "ops",
        "orders",
        "postmaster",
        "pr",
        "press",
        "privacy",
        "recruiting",
        "reply",
        "returns",
        "root",
        "sales",
        "security",
        "service",
        "services",
        "spam",
        "subscribe",
        "support",
        "sysadmin",
        "team",
        "unsubscribe",
        "webmaster",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "accountant",
        "bid",
        "buzz",
        "cam",
        "cf",
        "cfd",
        "click",
        "country",
        "cricket",
        "date",
        "download",
        "faith",
        "ga",
        "gdn",
        "gq",
        "icu",
        "kim",
        "link",
        "loan",
        "men",
        "ml",
        "monster",
        "mov",
        "party",
        "racing",
        "rest",
        "review",
        "sbs",
        "science",
        "stream",
        "tk",
        "top",
        "trade",
        "webcam",
        "win",
        "work",
        "xyz",
        "zip",
    }
)

BRAND_COMBO_TOKENS: frozenset[str] = frozenset(
    {
        "account",
        "accounts",
        "admin",
        "alert",
        "alerts",
        "app",
        "auth",
        "billing",
        "check",
        "claim",
        "cloud",
        "confirm",
        "connect",
        "console",
        "help",
        "helpdesk",
        "id",
        "invoice",
        "kyc",
        "login",
        "mail",
        "mfa",
        "my",
        "oauth",
        "official",
        "online",
        "pay",
        "payment",
        "payments",
        "portal",
        "reset",
        "safe",
        "secure",
        "security",
        "service",
        "signin",
        "signup",
        "sso",
        "support",
        "team",
        "update",
        "verify",
        "wallet",
        "web",
    }
)

# Unicode confusable / homoglyph map (Cyrillic, Greek, Latin extensions -> ASCII skeleton).
_UNICODE_CONFUSABLES: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0432": "b",  # в
    "\u0441": "c",  # с
    "\u0501": "d",  # ԁ
    "\u0435": "e",  # е
    "\u0451": "e",  # ё
    "\u0433": "r",  # г
    "\u04bb": "h",  # һ
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    "\u043d": "h",  # н
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0455": "s",  # ѕ
    "\u0442": "t",  # т
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u04cf": "l",  # ӏ
    # Cyrillic uppercase
    "\u0410": "a",
    "\u0412": "b",
    "\u0421": "c",
    "\u0415": "e",
    "\u041d": "h",
    "\u0406": "i",
    "\u041a": "k",
    "\u041c": "m",
    "\u041e": "o",
    "\u0420": "p",
    "\u0405": "s",
    "\u0422": "t",
    "\u0425": "x",
    # Greek
    "\u03b1": "a",  # α
    "\u03b2": "b",  # β
    "\u03b5": "e",  # ε
    "\u03b7": "n",  # η
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    "\u0391": "a",
    "\u0392": "b",
    "\u0395": "e",
    "\u0397": "h",
    "\u0399": "i",
    "\u039a": "k",
    "\u039c": "m",
    "\u039d": "n",
    "\u039f": "o",
    "\u03a1": "p",
    "\u03a4": "t",
    "\u03a7": "x",
    # Latin lookalikes / special
    "\u0131": "i",  # dotless i
    "\u0261": "g",  # script g
    "\uff41": "a",
    "\uff45": "e",
    "\uff49": "i",
    "\uff4f": "o",
}

_ASCII_DIGIT_HOMOGLYPHS: dict[str, str] = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "8": "b",
    "|": "l",
}

_MULTI_CHAR_HOMOGLYPHS: tuple[tuple[str, str], ...] = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("nn", "m"),
    ("ii", "u"),
)

# QWERTY keyboard adjacency map (lowercase ASCII letters + digits).
_QWERTY_ROWS = (
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def _build_qwerty_neighbors() -> dict[str, frozenset[str]]:
    coords: dict[str, tuple[int, int]] = {}
    for r, row in enumerate(_QWERTY_ROWS):
        for c, ch in enumerate(row):
            coords[ch] = (r, c)
    neighbors: dict[str, frozenset[str]] = {}
    for ch, (r, c) in coords.items():
        adj: set[str] = set()
        for other, (or_, oc) in coords.items():
            if other == ch:
                continue
            if abs(r - or_) <= 1 and abs(c - oc) <= 1:
                adj.add(other)
        neighbors[ch] = frozenset(adj)
    return neighbors


_QWERTY_NEIGHBORS = _build_qwerty_neighbors()

_MULTI_PART_PUBLIC_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.jp",
        "co.kr",
        "co.in",
        "com.br",
        "com.mx",
        "com.cn",
        "com.sg",
        "com.hk",
        "co.za",
        "eu.org",
    }
)

_LOCAL_PART_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MX_PROVIDER_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Google Workspace", ("google.com", "googlemail.com", "aspmx.l.google.com")),
    ("Microsoft 365", ("mail.protection.outlook.com", "outlook.com")),
    ("Proton Mail", ("protonmail.ch", "proton.me")),
    ("Mimecast", ("mimecast.com",)),
    ("Proofpoint", ("pphosted.com", "proofpoint.com")),
    ("Fastmail", ("messagingengine.com", "fastmail.com")),
    ("Zoho Mail", ("zoho.com", "zohomail.com")),
    ("Amazon SES / WorkMail", ("amazonaws.com",)),
    ("Cloudflare Email Routing", ("mx.cloudflare.net",)),
    ("Barracuda", ("barracudanetworks.com",)),
    ("Cisco IronPort", ("iphmx.com",)),
    ("Mailgun", ("mailgun.org",)),
    ("Postmark", ("postmarkapp.com",)),
    ("SendGrid", ("sendgrid.net",)),
)

_RISK_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _clamp(value: int, low: int = 0, high: int = 100) -> int:
    return max(low, min(high, value))


def _normalize_domain_input(raw: str) -> tuple[str, str, bool]:
    """Return ``(ascii_punycode_domain, unicode_domain, is_punycode)``.

    Handles full URLs (via ``urllib.parse.urlparse``), whitespace, trailing
    dots, and uppercase characters.
    """
    text = (raw or "").strip()
    if "://" in text:
        parsed = urlparse(text)
        text = parsed.hostname or text
    elif "/" in text and not text.startswith("["):
        parsed = urlparse("http://" + text)
        if parsed.hostname:
            text = parsed.hostname

    text = text.strip().rstrip(".").lower()
    if text.startswith("[") and text.endswith("]"):
        return text, text, False

    has_punycode_label = any(lbl.startswith("xn--") for lbl in text.split(".") if lbl)
    ascii_domain = text
    unicode_domain = text

    if any(ord(ch) > 127 for ch in text):
        try:
            ascii_domain = text.encode("idna").decode("ascii").lower()
        except UnicodeError:
            ascii_domain = text
        unicode_domain = unicodedata.normalize("NFC", text)
    elif has_punycode_label:
        try:
            decoded_labels = []
            for lbl in text.split("."):
                if lbl.startswith("xn--"):
                    decoded_labels.append(lbl.encode("ascii").decode("idna"))
                else:
                    decoded_labels.append(lbl)
            unicode_domain = unicodedata.normalize("NFC", ".".join(decoded_labels).lower())
        except UnicodeError:
            unicode_domain = text

    is_punycode = has_punycode_label or any(
        lbl.startswith("xn--") for lbl in ascii_domain.split(".") if lbl
    )
    return ascii_domain, unicode_domain, is_punycode


def _extract_tld(domain: str) -> str:
    if "." not in domain:
        return ""
    return domain.rsplit(".", 1)[-1].lower()


def _extract_registrable(domain: str) -> tuple[str, str]:
    """Return ``(registrable_label, suffix)`` using a compact public-suffix set."""
    labels = [lbl for lbl in domain.split(".") if lbl]
    if len(labels) == 0:
        return "", ""
    if len(labels) == 1:
        return labels[0], ""
    last_two = ".".join(labels[-2:])
    if len(labels) >= 3 and last_two in _MULTI_PART_PUBLIC_SUFFIXES:
        return labels[-3], last_two
    return labels[-2], labels[-1]


def _is_ip_literal(value: str) -> bool:
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if candidate.lower().startswith("ipv6:"):
        candidate = candidate[5:]
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _detect_scripts(text: str) -> list[str]:
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        code = ord(ch)
        if code < 128:
            scripts.add("Latin")
            continue
        name = unicodedata.name(ch, "")
        for script in ("CYRILLIC", "GREEK", "LATIN", "ARMENIAN", "HEBREW", "ARABIC", "CJK", "HIRAGANA", "KATAKANA", "HANGUL"):
            if script in name:
                scripts.add(script.capitalize() if script != "CJK" else "CJK")
                break
        else:
            scripts.add("Other")
    return sorted(scripts)


def _skeletonize(text: str, *, fold_digits: bool = True, fold_multi: bool = True) -> tuple[str, bool]:
    """Map Unicode confusables and optional digit/multi-char lookalikes to ASCII."""
    out: list[str] = []
    changed = False
    for ch in text.lower():
        if ch in _UNICODE_CONFUSABLES:
            out.append(_UNICODE_CONFUSABLES[ch])
            changed = True
        elif fold_digits and ch in _ASCII_DIGIT_HOMOGLYPHS:
            out.append(_ASCII_DIGIT_HOMOGLYPHS[ch])
            changed = True
        else:
            out.append(ch)
    folded = "".join(out)
    if fold_multi:
        for src, dst in _MULTI_CHAR_HOMOGLYPHS:
            if src in folded:
                folded = folded.replace(src, dst)
                changed = True
    return folded, changed


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr[j] = min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost)
        prev = curr
    return prev[-1]


def _damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment / Damerau-Levenshtein distance."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def _is_keyboard_adjacent_swap(a: str, b: str) -> bool:
    """True when ``a`` and ``b`` differ solely by 1-2 QWERTY-adjacent substitutions."""
    if len(a) != len(b) or a == b:
        return False
    diffs = [(ca, cb) for ca, cb in zip(a, b) if ca != cb]
    if not (1 <= len(diffs) <= 2):
        return False
    return all(cb in _QWERTY_NEIGHBORS.get(ca, frozenset()) for ca, cb in diffs)


def _is_valid_ascii_domain(domain: str) -> bool:
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    labels = domain.split(".")
    if any(not _DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        return False
    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return False
    return True


def _is_brand_combo(candidate_full: str, candidate_label: str, ref_label: str) -> Optional[str]:
    """Detect combos such as ``paypal-login.com``, ``secure-paypal.com``, ``paypal.login-check.com``."""
    if len(ref_label) < 3 or candidate_label == ref_label:
        return None
    tokens = [t for t in re.split(r"[-._]", candidate_label) if t]
    if ref_label in tokens and len(tokens) >= 2:
        other = [t for t in tokens if t != ref_label]
        if any(t in BRAND_COMBO_TOKENS for t in other):
            return "brand_phish_combo"
        return "brand_hyphen_combo"

    if ref_label in candidate_label:
        remainder = candidate_label.replace(ref_label, "").strip("-")
        if remainder in BRAND_COMBO_TOKENS:
            return "brand_phish_combo"
        if len(remainder) >= 2:
            for tok in BRAND_COMBO_TOKENS:
                if tok in remainder:
                    return "brand_phish_combo"
        return "brand_substring_combo"

    # Subdomain impersonation: e.g. paypal.com.evil.example or login.paypal.evil.example
    parts = candidate_full.split(".")
    if len(parts) >= 3 and ref_label in parts[:-2]:
        return "subdomain_brand_spoof"

    return None


def _risk_level_from_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# 1. Email / B2B lead domain assessment
# ---------------------------------------------------------------------------


def assess_email_domain(email: str) -> dict[str, Any]:
    """Assess an email address for B2B KYB trust and lead quality.

    Flags free providers, disposable throwaway domains (100+ built-in list),
    role accounts, suspicious TLDs, punycode (``xn--``) / non-ASCII IDN domains,
    IP literals, plus-addressing, and malformed syntax, returning a deterministic
    ``b2b_lead_score`` (``0-100``).
    """
    raw = "" if email is None else str(email)
    trimmed = raw.strip()
    if trimmed.lower().startswith("mailto:"):
        trimmed = trimmed[7:].strip()

    flags: list[str] = []
    reasons: list[str] = []
    recommendations: list[str] = []

    def _invalid(reason: str, flag: str = "invalid_syntax") -> dict[str, Any]:
        return {
            "email": trimmed,
            "normalized_email": "",
            "local_part": "",
            "domain": "",
            "unicode_domain": "",
            "tld": "",
            "valid_syntax": False,
            "classification": "invalid",
            "is_corporate": False,
            "is_free_provider": False,
            "is_disposable": False,
            "is_role_account": False,
            "is_suspicious_tld": False,
            "is_punycode": False,
            "has_non_ascii": False,
            "is_ip_domain": False,
            "has_plus_alias": False,
            "b2b_lead_score": 0,
            "score_breakdown": {"base": 0, "adjustments": [{"rule": flag, "delta": 0}]},
            "flags": [flag],
            "reasons": [reason],
            "recommendations": ["Provide a valid RFC 5322 email address using a corporate domain."],
        }

    if not trimmed or "@" not in trimmed:
        return _invalid("Email must contain a single '@' separator.")
    if trimmed.count("@") != 1:
        return _invalid("Email contains multiple '@' symbols.")
    if len(trimmed) > 320:
        return _invalid("Email exceeds maximum length of 320 characters.")
    if any(ch.isspace() for ch in trimmed):
        return _invalid("Email contains embedded whitespace.")

    local_part, raw_domain = trimmed.split("@", 1)
    if not local_part or not raw_domain:
        return _invalid("Email is missing local-part or domain.")
    if local_part.startswith(".") or local_part.endswith(".") or ".." in local_part:
        return _invalid("Local-part has leading, trailing, or consecutive dots.")

    has_non_ascii = any(ord(ch) > 127 for ch in trimmed)
    if not _LOCAL_PART_RE.match(local_part) and not any(ord(ch) > 127 for ch in local_part):
        return _invalid("Local-part contains invalid characters.")

    is_ip_domain = _is_ip_literal(raw_domain)
    ascii_domain, unicode_domain, is_punycode = _normalize_domain_input(raw_domain)

    if not is_ip_domain and not _is_valid_ascii_domain(ascii_domain):
        return _invalid(f"Domain '{raw_domain}' is not a valid hostname.", flag="invalid_domain")

    tld = "" if is_ip_domain else _extract_tld(ascii_domain)
    registrable_label, suffix = ("", "") if is_ip_domain else _extract_registrable(ascii_domain)
    registrable_domain = ascii_domain if is_ip_domain else (f"{registrable_label}.{suffix}" if suffix else ascii_domain)

    base_local = local_part.lower()
    has_plus_alias = "+" in base_local
    canonical_local = base_local.split("+", 1)[0]
    normalized_email = f"{base_local}@{ascii_domain}"

    is_free = registrable_domain in FREE_EMAIL_PROVIDERS or ascii_domain in FREE_EMAIL_PROVIDERS
    is_disposable = registrable_domain in DISPOSABLE_DOMAINS or ascii_domain in DISPOSABLE_DOMAINS
    is_role = canonical_local in ROLE_ACCOUNTS or base_local in ROLE_ACCOUNTS
    is_suspicious_tld = bool(tld) and tld in SUSPICIOUS_TLDS

    score = 85
    adjustments: list[dict[str, Any]] = []

    def _adjust(rule: str, delta: int, reason: str, flag: str) -> None:
        nonlocal score
        score += delta
        adjustments.append({"rule": rule, "delta": delta})
        flags.append(flag)
        reasons.append(reason)

    if is_disposable:
        _adjust(
            "disposable_domain",
            -80,
            f"Domain '{registrable_domain}' is a known disposable/throwaway email service.",
            "disposable",
        )
        recommendations.append("Block signup or require a verified corporate email address.")
    elif is_free:
        _adjust(
            "free_email_provider",
            -45,
            f"Domain '{registrable_domain}' is a consumer/free email provider.",
            "free_provider",
        )
        recommendations.append("Ask B2B leads for a work email to improve firmographic matching.")
    else:
        adjustments.append({"rule": "custom_domain_bonus", "delta": 10})
        score += 10
        reasons.append(f"Domain '{registrable_domain}' appears to be a custom/corporate domain.")

    if is_ip_domain:
        _adjust(
            "ip_literal_domain",
            -60,
            f"Domain '{raw_domain}' uses a raw IP literal instead of a DNS hostname.",
            "ip_literal",
        )
        recommendations.append("Reject raw IP-literal email addresses.")

    if is_role:
        _adjust(
            "role_account",
            -20,
            f"Local-part '{canonical_local}@' is a shared or automated role account.",
            "role_account",
        )
        recommendations.append("Request a named individual contact for higher deliverability and ownership.")

    if is_suspicious_tld:
        _adjust(
            "suspicious_tld",
            -25,
            f"Top-level domain '.{tld}' has elevated abuse/disposable prevalence.",
            "suspicious_tld",
        )
        recommendations.append("Verify company registration and DNS authentication records before approval.")

    if is_punycode:
        _adjust(
            "punycode_idn",
            -20,
            f"Domain contains punycode label(s) ('{ascii_domain}' -> '{unicode_domain}').",
            "punycode",
        )
        recommendations.append("Screen the decoded IDN domain for homoglyph impersonation.")

    if has_non_ascii and not is_punycode:
        _adjust(
            "non_ascii_email",
            -15,
            "Email contains non-ASCII Unicode characters.",
            "non_ascii",
        )

    scripts = _detect_scripts(unicode_domain)
    if len(scripts) > 1:
        _adjust(
            "mixed_script_domain",
            -25,
            f"Domain mixes multiple Unicode scripts ({', '.join(scripts)}).",
            "mixed_script",
        )
        recommendations.append("Flag for manual phishing/homoglyph review.")

    if has_plus_alias:
        _adjust(
            "plus_addressing",
            -5,
            "Local-part uses '+' subaddress aliasing.",
            "plus_alias",
        )

    # Very short or high-digit-ratio local parts often indicate throwaway/bot signups.
    digit_count = sum(ch.isdigit() for ch in canonical_local)
    if len(canonical_local) >= 6 and digit_count / len(canonical_local) >= 0.6:
        _adjust(
            "digit_heavy_local_part",
            -10,
            "Local-part is predominantly digits, consistent with automated account generation.",
            "digit_heavy_local",
        )

    # Excessive subdomain nesting (e.g., a.b.c.example.com)
    domain_labels = ascii_domain.split(".") if not is_ip_domain else []
    if len(domain_labels) >= 4:
        _adjust(
            "deep_subdomain",
            -10,
            f"Email domain has {len(domain_labels)} labels (deep subdomain).",
            "deep_subdomain",
        )

    if not is_disposable and not is_free and not is_ip_domain and not is_role and not is_suspicious_tld and not is_punycode and not has_plus_alias:
        score = max(score, 90)

    final_score = _clamp(score)
    is_corporate = not is_disposable and not is_free and not is_ip_domain

    if is_disposable:
        classification = "disposable"
    elif is_ip_domain or (is_suspicious_tld and (is_punycode or len(scripts) > 1)):
        classification = "suspicious"
    elif is_free:
        classification = "free_personal"
    elif is_role:
        classification = "corporate_role"
    else:
        classification = "corporate"

    if not recommendations:
        recommendations.append("Proceed with standard DNS auth (SPF/DMARC/MX) verification.")

    return {
        "email": trimmed,
        "normalized_email": normalized_email,
        "local_part": local_part,
        "domain": ascii_domain,
        "registrable_domain": registrable_domain,
        "unicode_domain": unicode_domain,
        "tld": tld,
        "scripts": scripts,
        "valid_syntax": True,
        "classification": classification,
        "is_corporate": is_corporate,
        "is_free_provider": is_free,
        "is_disposable": is_disposable,
        "is_role_account": is_role,
        "is_suspicious_tld": is_suspicious_tld,
        "is_punycode": is_punycode,
        "has_non_ascii": has_non_ascii,
        "is_ip_domain": is_ip_domain,
        "has_plus_alias": has_plus_alias,
        "b2b_lead_score": final_score,
        "score_breakdown": {"base": 85, "adjustments": adjustments},
        "flags": flags,
        "reasons": reasons,
        "recommendations": recommendations,
    }


# ---------------------------------------------------------------------------
# 2. Typosquat / Homoglyph / Mixed-script / Brand-combo detector
# ---------------------------------------------------------------------------


def detect_typosquat(
    domain: str,
    reference_domains: Iterable[str],
) -> dict[str, Any]:
    """Compare a candidate domain against trusted reference domains.

    Computes Levenshtein and Damerau-Levenshtein distances, detects Unicode
    homoglyphs and mixed-script spoofs, QWERTY keyboard-adjacent swaps,
    brand-prefix/suffix combos (e.g. ``paypal-login.com``), subdomain brand
    spoofs, and TLD swaps. Returns ``risk_level`` in
    ``{"low", "medium", "high", "critical"}``.
    """
    cand_ascii, cand_unicode, cand_punycode = _normalize_domain_input(domain)
    cand_label, cand_suffix = _extract_registrable(cand_ascii)
    cand_uni_label, _ = _extract_registrable(cand_unicode)
    cand_tld = _extract_tld(cand_ascii)
    cand_scripts = _detect_scripts(cand_uni_label or cand_unicode)
    mixed_script = len(cand_scripts) > 1
    non_latin_script = any(s != "Latin" for s in cand_scripts)
    cand_skeleton, cand_skeleton_changed = _skeletonize(cand_uni_label)

    # Also build a digit-only-unfolded skeleton to distinguish Unicode homoglyphs from ASCII 0/1/rn.
    cand_uni_skel, cand_uni_changed = _skeletonize(cand_uni_label, fold_digits=False, fold_multi=False)

    refs = [r for r in (str(x).strip() for x in reference_domains) if r]
    matches: list[dict[str, Any]] = []
    exact_match = False
    exact_match_domain: Optional[str] = None

    for ref_raw in refs:
        ref_ascii, ref_unicode, _ = _normalize_domain_input(ref_raw)
        ref_label, ref_suffix = _extract_registrable(ref_ascii)
        ref_tld = _extract_tld(ref_ascii)
        ref_skeleton, _ = _skeletonize(ref_label)

        if not ref_ascii or not ref_label:
            continue

        if cand_ascii == ref_ascii and not mixed_script and not cand_uni_changed:
            exact_match = True
            exact_match_domain = ref_ascii
            continue

        lev = _levenshtein(cand_label, ref_label)
        dam = _damerau_levenshtein(cand_label, ref_label)
        skel_dam = _damerau_levenshtein(cand_skeleton, ref_skeleton)

        techniques: list[str] = []
        score = 0

        # 1. Exact unicode homoglyph spoof (same skeleton, different raw/punycode chars)
        if cand_uni_changed and cand_uni_skel == ref_label and (cand_unicode != ref_unicode or cand_ascii != ref_ascii):
            techniques.append("unicode_homoglyph")
            score = max(score, 95)

        if mixed_script:
            techniques.append("mixed_script")
            score = max(score, 65)

        # 2. ASCII homoglyph spoof (e.g., paypa1 -> paypal, g00gle -> google, rnic -> mic)
        if cand_skeleton == ref_label and cand_label != ref_label and cand_skeleton_changed:
            if "unicode_homoglyph" not in techniques:
                techniques.append("homoglyph_substitution")
                score = max(score, 90)

        # 3. Same registrable label with different TLD (e.g. stripe.xyz vs stripe.com)
        if cand_label == ref_label and cand_suffix != ref_suffix:
            techniques.append("tld_swap")
            tld_score = 78 if cand_tld in SUSPICIOUS_TLDS else 65
            score = max(score, tld_score)

        # 4. Brand combo / phishing prefix-suffix / subdomain spoof
        combo = _is_brand_combo(cand_ascii, cand_label, ref_label)
        if combo:
            techniques.append(combo)
            if combo in ("brand_phish_combo", "subdomain_brand_spoof"):
                score = max(score, 85 if cand_tld in SUSPICIOUS_TLDS else 80)
            elif combo == "brand_hyphen_combo":
                score = max(score, 72)
            else:
                score = max(score, 58)

        # 5. Keyboard-adjacent swap
        if _is_keyboard_adjacent_swap(cand_label, ref_label):
            techniques.append("keyboard_adjacent_swap")
            score = max(score, 78)

        # 6. Classic Damerau-Levenshtein typosquat (transposition, omission, insertion, substitution)
        max_len = max(len(cand_label), len(ref_label), 1)
        similarity = round(1.0 - (min(dam, skel_dam) / max_len), 4)

        if 0 < dam <= 2:
            if dam == 1 and lev == 2:
                techniques.append("transposition")
            elif len(cand_label) < len(ref_label) and dam == 1:
                techniques.append("character_omission")
            elif len(cand_label) > len(ref_label) and dam == 1:
                techniques.append("character_insertion")
            else:
                techniques.append("edit_distance_close")
            base_dl = 82 if dam == 1 else (66 if max_len >= 6 else 48)
            score = max(score, base_dl)
        elif skel_dam == 1 and cand_label != ref_label:
            techniques.append("homoglyph_near_match")
            score = max(score, 84)
        elif dam == 3 and max_len >= 8 and similarity >= 0.65:
            techniques.append("edit_distance_moderate")
            score = max(score, 42)

        # Slight bump for punycode / non-Latin / suspicious TLD when another signal fired.
        if techniques:
            if cand_punycode:
                if "punycode_idn" not in techniques:
                    techniques.append("punycode_idn")
                score += 5
            if non_latin_script and "non_latin_script" not in techniques:
                techniques.append("non_latin_script")
                score += 5
            if cand_tld in SUSPICIOUS_TLDS and "suspicious_tld" not in techniques:
                techniques.append("suspicious_tld")
                score += 5

            score = _clamp(score)
            risk_level = _risk_level_from_score(score)
            matches.append(
                {
                    "reference_domain": ref_ascii,
                    "risk_score": score,
                    "risk_level": risk_level,
                    "levenshtein_distance": lev,
                    "damerau_levenshtein_distance": dam,
                    "skeleton_distance": skel_dam,
                    "similarity": similarity,
                    "techniques": techniques,
                }
            )

    matches.sort(key=lambda m: (-m["risk_score"], m["damerau_levenshtein_distance"], m["reference_domain"]))

    if exact_match and not matches:
        overall_score = 0
        overall_level = "low"
        is_typosquat = False
        top_match = None
    elif matches:
        top_match = matches[0]
        overall_score = top_match["risk_score"]
        overall_level = top_match["risk_level"]
        is_typosquat = overall_score >= 30
    else:
        top_match = None
        overall_score = 0
        if mixed_script:
            overall_score = 65
        elif cand_punycode:
            overall_score = 30
        overall_level = _risk_level_from_score(overall_score)
        is_typosquat = False

    return {
        "domain": cand_ascii,
        "unicode_domain": cand_unicode,
        "skeleton": cand_skeleton,
        "tld": cand_tld,
        "is_punycode": cand_punycode,
        "scripts": cand_scripts,
        "is_mixed_script": mixed_script,
        "exact_match": exact_match,
        "exact_match_domain": exact_match_domain,
        "is_typosquat": is_typosquat,
        "risk_score": overall_score,
        "risk_level": overall_level,
        "top_match": top_match,
        "matches": matches,
    }


# ---------------------------------------------------------------------------
# 3. SPF / DMARC / MX / security.txt deterministic evaluator
# ---------------------------------------------------------------------------


def _parse_spf(spf_txt: Optional[str]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    remediation: list[str] = []

    if spf_txt is None or not str(spf_txt).strip():
        findings.append(
            {
                "severity": "high",
                "code": "spf_missing",
                "message": "No SPF TXT record was provided.",
            }
        )
        remediation.append("Publish an SPF record such as: v=spf1 include:_spf.yourprovider.com -all")
        return {
            "present": False,
            "valid": False,
            "raw": "",
            "all_qualifier": None,
            "dns_lookup_count": 0,
            "mechanisms": [],
            "has_ptr": False,
            "has_open_cidr": False,
            "spoofing_penalty": 35,
            "findings": findings,
            "remediation": remediation,
        }

    raw = str(spf_txt).strip()
    tokens = raw.split()
    valid = tokens[0].lower() == "v=spf1"
    penalty = 0

    if not valid:
        findings.append(
            {
                "severity": "high",
                "code": "spf_invalid_version",
                "message": "SPF record does not start with 'v=spf1'.",
            }
        )
        remediation.append("Begin the SPF TXT record with 'v=spf1' (RFC 7208).")
        return {
            "present": True,
            "valid": False,
            "raw": raw,
            "all_qualifier": None,
            "dns_lookup_count": 0,
            "mechanisms": tokens,
            "has_ptr": False,
            "has_open_cidr": False,
            "spoofing_penalty": 35,
            "findings": findings,
            "remediation": remediation,
        }

    all_qualifiers: list[str] = []
    all_index: Optional[int] = None
    dns_lookup_count = 0
    has_ptr = False
    has_open_cidr = False
    has_redirect = False

    for idx, tok in enumerate(tokens[1:], start=1):
        low = tok.lower()
        if low in ("+all", "-all", "~all", "?all", "all"):
            qual = "+" if low == "all" else low[0]
            all_qualifiers.append(qual)
            if all_index is None:
                all_index = idx
            continue

        stripped = low.lstrip("+-~?")
        if stripped.startswith("include:"):
            dns_lookup_count += 1
        elif stripped == "a" or stripped.startswith(("a:", "a/")):
            dns_lookup_count += 1
        elif stripped == "mx" or stripped.startswith(("mx:", "mx/")):
            dns_lookup_count += 1
        elif stripped == "ptr" or stripped.startswith("ptr:"):
            dns_lookup_count += 1
            has_ptr = True
        elif stripped.startswith("exists:"):
            dns_lookup_count += 1
        elif stripped.startswith("redirect="):
            dns_lookup_count += 1
            has_redirect = True
        elif stripped.startswith("ip4:"):
            cidr = stripped[4:]
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 4 and net.prefixlen <= 8:
                    has_open_cidr = True
            except ValueError:
                findings.append(
                    {
                        "severity": "medium",
                        "code": "spf_invalid_ip4",
                        "message": f"Invalid IPv4 mechanism '{tok}' in SPF record.",
                    }
                )
                penalty += 8
        elif stripped.startswith("ip6:"):
            cidr = stripped[4:]
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 6 and net.prefixlen <= 16:
                    has_open_cidr = True
            except ValueError:
                findings.append(
                    {
                        "severity": "medium",
                        "code": "spf_invalid_ip6",
                        "message": f"Invalid IPv6 mechanism '{tok}' in SPF record.",
                    }
                )
                penalty += 8

    all_qualifier = all_qualifiers[0] if all_qualifiers else None

    if len(all_qualifiers) > 1:
        penalty += 10
        findings.append(
            {
                "severity": "medium",
                "code": "spf_multiple_all",
                "message": "SPF record contains multiple 'all' mechanisms.",
            }
        )
        remediation.append("Keep exactly one terminal 'all' mechanism ('-all') at the end of the SPF record.")

    if all_index is not None and all_index < len(tokens) - 1:
        findings.append(
            {
                "severity": "low",
                "code": "spf_trailing_mechanisms",
                "message": "Mechanisms appear after 'all' and will never be evaluated.",
            }
        )
        remediation.append("Move or remove mechanisms appearing after the terminal 'all' token.")

    if all_qualifier == "+":
        penalty += 40
        findings.append(
            {
                "severity": "critical",
                "code": "spf_pass_all",
                "message": "SPF uses '+all' (or bare 'all'), authorizing any IP on the Internet to spoof this domain.",
            }
        )
        remediation.append("Replace '+all' with '-all' (hard fail) immediately after confirming legitimate senders.")
    elif all_qualifier == "?":
        penalty += 25
        findings.append(
            {
                "severity": "high",
                "code": "spf_neutral_all",
                "message": "SPF uses '?all' (neutral), offering virtually no spoofing protection.",
            }
        )
        remediation.append("Change '?all' to '~all' during monitoring and then '-all' for enforcement.")
    elif all_qualifier == "~":
        penalty += 10
        findings.append(
            {
                "severity": "medium",
                "code": "spf_softfail_all",
                "message": "SPF uses '~all' (softfail); spoofed mail may still be accepted without strict DMARC.",
            }
        )
        remediation.append("Upgrade '~all' to '-all' once all legitimate sending sources are included.")
    elif all_qualifier == "-":
        findings.append(
            {
                "severity": "info",
                "code": "spf_hardfail_all",
                "message": "SPF enforces strict hardfail ('-all').",
            }
        )
    elif not has_redirect:
        penalty += 20
        findings.append(
            {
                "severity": "high",
                "code": "spf_missing_all",
                "message": "SPF record has no 'all' qualifier and no 'redirect=' modifier.",
            }
        )
        remediation.append("Append '-all' to the end of your SPF record.")

    if dns_lookup_count > 10:
        penalty += 20
        findings.append(
            {
                "severity": "high",
                "code": "spf_lookup_limit_exceeded",
                "message": f"SPF requires {dns_lookup_count} DNS lookups, exceeding RFC 7208 limit of 10 (PermError).",
            }
        )
        remediation.append("Flatten or consolidate SPF includes to stay at or below 10 DNS-querying mechanisms.")
    elif dns_lookup_count >= 8:
        penalty += 5
        findings.append(
            {
                "severity": "low",
                "code": "spf_lookup_limit_near",
                "message": f"SPF uses {dns_lookup_count}/10 allowed DNS lookups.",
            }
        )

    if has_ptr:
        penalty += 10
        findings.append(
            {
                "severity": "medium",
                "code": "spf_deprecated_ptr",
                "message": "SPF uses deprecated 'ptr' mechanism (RFC 7208 section 5.5).",
            }
        )
        remediation.append("Remove the 'ptr' mechanism and replace it with explicit ip4/ip6 or include entries.")

    if has_open_cidr:
        penalty += 35
        findings.append(
            {
                "severity": "critical",
                "code": "spf_overly_broad_cidr",
                "message": "SPF authorizes an overly broad CIDR range (/8 or wider IPv4, /16 or wider IPv6).",
            }
        )
        remediation.append("Restrict ip4/ip6 ranges to your actual mail relay /32 or /24 blocks.")

    return {
        "present": True,
        "valid": True,
        "raw": raw,
        "all_qualifier": all_qualifier,
        "dns_lookup_count": dns_lookup_count,
        "mechanisms": tokens[1:],
        "has_ptr": has_ptr,
        "has_open_cidr": has_open_cidr,
        "has_redirect": has_redirect,
        "spoofing_penalty": _clamp(penalty, 0, 50),
        "findings": findings,
        "remediation": remediation,
    }


def _parse_dmarc(dmarc_txt: Optional[str]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    remediation: list[str] = []

    if dmarc_txt is None or not str(dmarc_txt).strip():
        findings.append(
            {
                "severity": "high",
                "code": "dmarc_missing",
                "message": "No DMARC TXT record was provided for _dmarc.<domain>.",
            }
        )
        remediation.append(
            "Publish _dmarc.<domain> TXT: v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc@yourdomain.com"
        )
        return {
            "present": False,
            "valid": False,
            "raw": "",
            "tags": {},
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "adkim": None,
            "aspf": None,
            "rua": None,
            "ruf": None,
            "spoofing_penalty": 45,
            "findings": findings,
            "remediation": remediation,
        }

    raw = str(dmarc_txt).strip()
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    tags: dict[str, str] = {}
    for part in parts:
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    if tags.get("v", "").upper() != "DMARC1":
        findings.append(
            {
                "severity": "high",
                "code": "dmarc_invalid_version",
                "message": "DMARC record must start with 'v=DMARC1'.",
            }
        )
        remediation.append("Set the first DMARC tag to 'v=DMARC1;'.")
        return {
            "present": True,
            "valid": False,
            "raw": raw,
            "tags": tags,
            "policy": tags.get("p"),
            "subdomain_policy": tags.get("sp"),
            "pct": None,
            "adkim": tags.get("adkim"),
            "aspf": tags.get("aspf"),
            "rua": tags.get("rua"),
            "ruf": tags.get("ruf"),
            "spoofing_penalty": 45,
            "findings": findings,
            "remediation": remediation,
        }

    penalty = 0
    policy = tags.get("p", "").lower() or None
    sub_policy = tags.get("sp", "").lower() or None
    adkim = tags.get("adkim", "r").lower()
    aspf = tags.get("aspf", "r").lower()
    rua = tags.get("rua")
    ruf = tags.get("ruf")

    pct: Optional[int] = None
    if "pct" in tags:
        try:
            pct = int(tags["pct"])
            if not (0 <= pct <= 100):
                raise ValueError("pct out of range")
        except ValueError:
            penalty += 10
            pct = None
            findings.append(
                {
                    "severity": "medium",
                    "code": "dmarc_invalid_pct",
                    "message": f"Invalid DMARC pct value '{tags['pct']}' (must be 0-100).",
                }
            )
            remediation.append("Set 'pct=100' once DMARC reporting confirms legitimate traffic passes.")
    else:
        pct = 100

    if policy == "reject":
        findings.append(
            {
                "severity": "info",
                "code": "dmarc_reject",
                "message": "DMARC enforces strongest policy 'p=reject'.",
            }
        )
    elif policy == "quarantine":
        penalty += 12
        findings.append(
            {
                "severity": "medium",
                "code": "dmarc_quarantine",
                "message": "DMARC uses 'p=quarantine'; unauthenticated mail is quarantined rather than rejected.",
            }
        )
        remediation.append("Upgrade DMARC policy from 'p=quarantine' to 'p=reject'.")
    elif policy == "none":
        penalty += 35
        findings.append(
            {
                "severity": "high",
                "code": "dmarc_none",
                "message": "DMARC is in monitor-only mode ('p=none') and does not block spoofed email.",
            }
        )
        remediation.append("Advance DMARC from 'p=none' to 'p=quarantine' and then 'p=reject' after reviewing rua reports.")
    else:
        penalty += 40
        findings.append(
            {
                "severity": "critical",
                "code": "dmarc_invalid_policy",
                "message": f"DMARC policy 'p={policy or ''}' is missing or invalid.",
            }
        )
        remediation.append("Set 'p=reject' (or 'p=quarantine' during rollout) in the DMARC record.")

    if pct is not None and pct < 100 and policy in ("quarantine", "reject"):
        partial_pen = 12 if pct < 50 else 6
        penalty += partial_pen
        findings.append(
            {
                "severity": "medium",
                "code": "dmarc_partial_pct",
                "message": f"DMARC enforcement only applies to {pct}% of failing messages (pct={pct}).",
            }
        )
        remediation.append("Increase 'pct=100' so enforcement covers all mail.")

    if sub_policy is None and policy in ("quarantine", "reject"):
        findings.append(
            {
                "severity": "low",
                "code": "dmarc_implicit_sp",
                "message": "Subdomain policy 'sp=' is omitted (inherits 'p=').",
            }
        )
    elif sub_policy == "none":
        penalty += 12
        findings.append(
            {
                "severity": "high",
                "code": "dmarc_subdomain_none",
                "message": "Subdomain policy 'sp=none' leaves subdomains unprotected from spoofing.",
            }
        )
        remediation.append("Set 'sp=reject' to protect subdomains against spoofing.")

    if not rua:
        penalty += 5
        findings.append(
            {
                "severity": "low",
                "code": "dmarc_missing_rua",
                "message": "No aggregate reporting URI ('rua=') configured.",
            }
        )
        remediation.append("Add 'rua=mailto:dmarc-reports@yourdomain.com' to receive aggregate reports.")
    elif not any(part.strip().lower().startswith("mailto:") for part in rua.split(",")):
        penalty += 4
        findings.append(
            {
                "severity": "low",
                "code": "dmarc_invalid_rua",
                "message": "DMARC 'rua=' URI should use the 'mailto:' scheme.",
            }
        )

    if adkim == "r" and aspf == "r" and policy == "reject":
        findings.append(
            {
                "severity": "info",
                "code": "dmarc_relaxed_alignment",
                "message": "Both DKIM and SPF use relaxed alignment ('r'); strict ('s') provides tighter subdomain isolation.",
            }
        )

    return {
        "present": True,
        "valid": True,
        "raw": raw,
        "tags": tags,
        "policy": policy,
        "subdomain_policy": sub_policy or policy,
        "pct": pct,
        "adkim": adkim,
        "aspf": aspf,
        "rua": rua,
        "ruf": ruf,
        "spoofing_penalty": _clamp(penalty, 0, 50),
        "findings": findings,
        "remediation": remediation,
    }


def _parse_mx_hosts(mx_hosts: Optional[Iterable[str]]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    remediation: list[str] = []

    if mx_hosts is None:
        return {
            "present": False,
            "is_null_mx": False,
            "count": 0,
            "hosts": [],
            "providers": [],
            "spoofing_penalty": 5,
            "findings": [
                {
                    "severity": "info",
                    "code": "mx_not_provided",
                    "message": "No MX hosts provided for evaluation.",
                }
            ],
            "remediation": [],
        }

    entries = [str(h).strip() for h in mx_hosts if str(h).strip()]
    if not entries:
        findings.append(
            {
                "severity": "medium",
                "code": "mx_empty",
                "message": "MX record list is empty. For non-sending domains publish RFC 7505 Null MX ('0 .').",
            }
        )
        remediation.append("If this domain does not receive email, publish a Null MX record ('0 .').")
        return {
            "present": False,
            "is_null_mx": False,
            "count": 0,
            "hosts": [],
            "providers": [],
            "spoofing_penalty": 10,
            "findings": findings,
            "remediation": remediation,
        }

    parsed_hosts: list[dict[str, Any]] = []
    providers: set[str] = set()
    is_null_mx = False
    penalty = 0

    for entry in entries:
        parts = entry.split()
        priority: Optional[int] = None
        host = entry
        if len(parts) == 2 and parts[0].isdigit():
            priority = int(parts[0])
            host = parts[1]
        if host == "." and (priority == 0 or priority is None):
            is_null_mx = True
            parsed_hosts.append({"priority": 0, "host": "."})
            continue
        clean_host = host.rstrip(".").lower()
        is_ip = _is_ip_literal(clean_host)
        parsed_hosts.append({"priority": priority, "host": clean_host})
        if is_ip:
            penalty += 10
            findings.append(
                {
                    "severity": "high",
                    "code": "mx_ip_literal",
                    "message": f"MX entry '{entry}' points directly to an IP address (violates RFC 5321).",
                }
            )
            remediation.append("Point MX records to DNS hostnames rather than raw IP addresses.")
        if _extract_tld(clean_host) in SUSPICIOUS_TLDS:
            penalty += 8
            findings.append(
                {
                    "severity": "medium",
                    "code": "mx_suspicious_tld",
                    "message": f"MX host '{clean_host}' uses a high-abuse TLD.",
                }
            )
        for prov_name, suffixes in _MX_PROVIDER_PATTERNS:
            if any(clean_host == s or clean_host.endswith("." + s) for s in suffixes):
                providers.add(prov_name)

    if is_null_mx:
        if len(entries) > 1:
            penalty += 5
            findings.append(
                {
                    "severity": "medium",
                    "code": "mx_null_with_others",
                    "message": "Null MX ('0 .') should be the only MX record for a domain (RFC 7505).",
                }
            )
            remediation.append("Remove additional MX records when using Null MX ('0 .').")
        else:
            findings.append(
                {
                    "severity": "info",
                    "code": "mx_null_rfc7505",
                    "message": "Domain publishes RFC 7505 Null MX ('0 .'), explicitly declaring it receives no email.",
                }
            )

    return {
        "present": True,
        "is_null_mx": is_null_mx,
        "count": len(parsed_hosts),
        "hosts": parsed_hosts,
        "providers": sorted(providers),
        "spoofing_penalty": _clamp(penalty, 0, 20),
        "findings": findings,
        "remediation": remediation,
    }


def _parse_security_txt(security_txt: Optional[str]) -> dict[str, Any]:
    if security_txt is None or not str(security_txt).strip():
        return {
            "present": False,
            "valid": False,
            "fields": {},
            "expired": None,
            "findings": [],
            "remediation": [],
        }

    fields: dict[str, list[str]] = {}
    for raw_line in str(security_txt).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        fields.setdefault(k.strip().lower(), []).append(v.strip())

    findings: list[dict[str, str]] = []
    remediation: list[str] = []
    has_contact = bool(fields.get("contact"))
    has_expires = bool(fields.get("expires"))
    expired: Optional[bool] = None

    if not has_contact:
        findings.append(
            {
                "severity": "medium",
                "code": "security_txt_missing_contact",
                "message": "RFC 9116 security.txt is missing required 'Contact:' field.",
            }
        )
        remediation.append("Add a 'Contact:' URI (mailto:security@domain or https://) to /.well-known/security.txt.")

    if not has_expires:
        findings.append(
            {
                "severity": "medium",
                "code": "security_txt_missing_expires",
                "message": "RFC 9116 security.txt is missing required 'Expires:' timestamp.",
            }
        )
        remediation.append("Add an ISO-8601 UTC 'Expires:' timestamp (within 1 year) to /.well-known/security.txt.")
    else:
        exp_raw = fields["expires"][0].replace("Z", "+00:00")
        try:
            exp_dt = datetime.fromisoformat(exp_raw)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            expired = exp_dt < datetime.now(timezone.utc)
            if expired:
                findings.append(
                    {
                        "severity": "low",
                        "code": "security_txt_expired",
                        "message": f"security.txt expired at {fields['expires'][0]}.",
                    }
                )
                remediation.append("Refresh the 'Expires:' timestamp in /.well-known/security.txt.")
        except ValueError:
            findings.append(
                {
                    "severity": "low",
                    "code": "security_txt_invalid_expires",
                    "message": f"security.txt 'Expires:' value '{fields['expires'][0]}' is not valid ISO-8601.",
                }
            )

    valid = has_contact and has_expires and expired is False
    return {
        "present": True,
        "valid": valid,
        "fields": fields,
        "expired": expired,
        "findings": findings,
        "remediation": remediation,
    }


def evaluate_dns_auth_records(
    spf_txt: Optional[str] = None,
    dmarc_txt: Optional[str] = None,
    mx_hosts: Optional[Iterable[str]] = None,
    security_txt: Optional[str] = None,
) -> dict[str, Any]:
    """Deterministically grade SPF, DMARC, MX, and optional RFC 9116 ``security.txt``.

    Returns:
        dict with ``spoofing_score`` (``0-100``, higher = easier to spoof / worse),
        ``trust_score`` (``100 - spoofing_score``), ``spoofing_risk_level``,
        ``grade`` (``A+`` to ``F``), parsed component evaluations, ``findings``,
        and exact ``remediation`` steps.
    """
    spf = _parse_spf(spf_txt)
    dmarc = _parse_dmarc(dmarc_txt)
    mx = _parse_mx_hosts(mx_hosts)
    sec = _parse_security_txt(security_txt)

    spoofing_score = spf["spoofing_penalty"] + dmarc["spoofing_penalty"] + mx["spoofing_penalty"]

    # Bonus reduction for valid Null MX paired with strict SPF/DMARC (defensively parked domain).
    if mx["is_null_mx"] and spf["all_qualifier"] == "-" and dmarc["policy"] == "reject":
        spoofing_score = max(0, spoofing_score - 5)

    spoofing_score = _clamp(spoofing_score, 0, 100)
    trust_score = 100 - spoofing_score

    if spoofing_score <= 5 and spf["all_qualifier"] == "-" and dmarc["policy"] == "reject":
        grade = "A+"
    elif spoofing_score <= 15:
        grade = "A"
    elif spoofing_score <= 30:
        grade = "B"
    elif spoofing_score <= 50:
        grade = "C"
    elif spoofing_score <= 70:
        grade = "D"
    else:
        grade = "F"

    if spoofing_score >= 70:
        risk_level = "critical"
    elif spoofing_score >= 45:
        risk_level = "high"
    elif spoofing_score >= 20:
        risk_level = "medium"
    else:
        risk_level = "low"

    findings = spf["findings"] + dmarc["findings"] + mx["findings"] + sec["findings"]
    # Deduplicate remediation while preserving order.
    seen_rem: set[str] = set()
    remediation: list[str] = []
    for item in spf["remediation"] + dmarc["remediation"] + mx["remediation"] + sec["remediation"]:
        if item not in seen_rem:
            seen_rem.add(item)
            remediation.append(item)

    if not remediation:
        remediation.append("DNS email authentication records follow best practices; maintain monitoring via DMARC rua reports.")

    return {
        "grade": grade,
        "spoofing_score": spoofing_score,
        "trust_score": trust_score,
        "spoofing_risk_level": risk_level,
        "spf": spf,
        "dmarc": dmarc,
        "mx": mx,
        "security_txt": sec,
        "findings": findings,
        "remediation": remediation,
    }
