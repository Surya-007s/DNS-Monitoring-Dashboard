"""
common.py
=========
Shared constants and small algorithms used by more than one module.

Keeping these here (instead of copy-pasting into log_parser.py and
detectors.py separately) guarantees that, e.g., "how we split a domain into
subdomain + registrable domain" is defined exactly once. If parsing and
detection ever disagreed on that logic, alerts would silently point at the
wrong domain.

Version 2 changes:
  * Public Suffix List splitting through ``tldextract`` with an offline
    snapshot (fixes F4: gov.in, nic.in, ac.in, edu.in, com.sg, co.kr,
    com.pk ... no longer collapse to the wrong registrable domain).
  * A deterministic fallback for environments without tldextract.
  * Homoglyph normalisation used by typosquat v2.
  * Allowlist helpers shared by detectors and exports.
"""

from __future__ import annotations

import ipaddress
import math
from functools import lru_cache

# ---------------------------------------------------------------------------
# Brand watchlist fallback (config.yaml is the real source of truth)
# ---------------------------------------------------------------------------
BRAND_WATCHLIST = [
    "google.com",
    "paypal.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "facebook.com",
    "github.com",
    "netflix.com",
    "chase.com",
    "dropbox.com",
    "instagram.com",
    "whatsapp.com",
    "linkedin.com",
    "twitter.com",
    "hdfcbank.com",
    "icicibank.com",
    "sbi.co.in",
    "axisbank.com",
    "kotak.com",
    "flipkart.com",
    "swiggy.com",
    "zomato.com",
    "paytm.com",
    "phonepe.com",
    "binance.com",
    "coinbase.com",
    "metamask.io",
    "docusign.com",
    "salesforce.com",
    "zoom.us",
    "slack.com",
    "spotify.com",
    "steamcommunity.com",
    "telegram.org",
]

# ---------------------------------------------------------------------------
# MITRE ATT&CK reference (id -> technique name), so every module/alert/report
# uses identical labels instead of re-typing technique names.
# ---------------------------------------------------------------------------
MITRE_TECHNIQUES = {
    "T1568.002": "Dynamic Resolution: Domain Generation Algorithms",
    "T1568.001": "Dynamic Resolution: Fast Flux DNS",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1590.002": "Gather Victim Network Information: DNS Information",
    "T1583.001": "Acquire Infrastructure: Domains",
}

# Real ATT&CK tactic each technique above belongs to (verified against
# attack.mitre.org - not invented for this project). Multiple detectors can
# legitimately share a technique ID: DGA and Fast Flux are both
# sub-techniques of T1568 "Dynamic Resolution"; tunneling, beaconing and
# encrypted-DNS evasion are all T1071.004 "DNS" because they're the same
# underlying technique used for different purposes; typosquatting and
# newly-registered-domain scoring are both T1583.001 "Acquire
# Infrastructure: Domains" because both are about attacker-owned domains,
# just detected via a different signal (string similarity vs. registration
# recency).
MITRE_TACTIC = {
    "T1568.002": "Command and Control",
    "T1568.001": "Command and Control",
    "T1071.004": "Command and Control",
    "T1590.002": "Reconnaissance",
    "T1583.001": "Resource Development",
}
TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Command and Control"]

# A few real, well-known public DoH (DNS-over-HTTPS) resolvers. Traffic to
# these is not inherently malicious (plenty of legitimate software uses
# them) - but on a network that expects to see and inspect plain DNS, a
# client resolving one of these is a signal it may be about to move its DNS
# resolution outside that visibility.
KNOWN_DOH_PROVIDERS = [
    "cloudflare-dns.com",
    "dns.google",
    "doh.opendns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
    "doh.libredns.gr",
]

# Icon + short display label, purely for the dashboard's UI.
DETECTOR_META = {
    "dga":              {"icon": "\U0001F3B2", "label": "DGA Domain"},
    "tunneling":        {"icon": "\U0001F573\uFE0F", "label": "DNS Tunneling"},
    "beaconing":        {"icon": "\U0001F4E1", "label": "C2 Beaconing"},
    "nxdomain_spike":   {"icon": "\U0001F50D", "label": "Recon / NXDOMAIN Spike"},
    "typosquat":        {"icon": "\U0001F3AD", "label": "Typosquat"},
    "fast_flux":        {"icon": "\U0001F300", "label": "Fast-Flux DNS"},
    "doh_evasion":      {"icon": "\U0001F512", "label": "Encrypted-DNS Evasion"},
    "newly_registered": {"icon": "\U0001F195", "label": "Newly Registered Domain"},
}

# ---------------------------------------------------------------------------
# Public-suffix handling
# ---------------------------------------------------------------------------
# Kept as an explicit fallback for installs where tldextract is unavailable
# and for public suffixes that have no registrable label (mail.gov.in).
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "ltd.uk", "plc.uk", "me.uk",
    "co.in", "net.in", "org.in", "gov.in", "nic.in", "ac.in", "edu.in",
    "firm.in", "gen.in", "ind.in", "res.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.za", "org.za", "gov.za", "ac.za", "net.za",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
    "com.pk", "net.pk", "org.pk", "gov.pk", "edu.pk",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr",
    "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
    "com.my", "net.my", "org.my", "gov.my", "edu.my",
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw",
    "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua",
    "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
    "com.ru", "net.ru", "org.ru", "gov.ru", "edu.ru",
    "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa",
    "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg",
    "co.il", "org.il", "gov.il", "ac.il",
    "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
    "co.id", "or.id", "ac.id", "go.id", "web.id",
    "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
    "co.th", "or.th", "ac.th", "go.th", "in.th",
    "com.ng", "net.ng", "org.ng", "gov.ng", "edu.ng",
    "co.ke", "or.ke", "ac.ke", "go.ke",
    "com.bd", "net.bd", "org.bd", "gov.bd", "edu.bd",
    "com.np", "net.np", "org.np", "gov.np", "edu.np",
    "com.lk", "net.lk", "org.lk", "gov.lk", "edu.lk",
    "com.kw", "net.kw", "org.kw", "gov.kw", "edu.kw",
    "com.qa", "net.qa", "org.qa", "gov.qa", "edu.qa",
    "com.om", "net.om", "org.om", "gov.om", "edu.om",
    "com.bh", "net.bh", "org.bh", "gov.bh", "edu.bh",
    "com.jo", "net.jo", "org.jo", "gov.jo", "edu.jo",
    "com.lb", "net.lb", "org.lb", "gov.lb", "edu.lb",
    "co.ma", "org.ma", "gov.ma", "ac.ma",
    "com.dz", "net.dz", "org.dz", "gov.dz", "edu.dz",
    "com.tn", "net.tn", "org.tn", "gov.tn", "edu.tn",
    "co.ug", "or.ug", "ac.ug", "go.ug",
    "co.tz", "or.tz", "ac.tz", "go.tz",
    "co.zw", "org.zw", "gov.zw", "ac.zw",
}

try:  # optional dependency; offline snapshot only
    import tldextract as _tldextract

    _EXTRACT = _tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
except Exception:  # pragma: no cover - exercised only without tldextract
    _EXTRACT = None


def _fallback_split(fqdn: str):
    labels = fqdn.split(".")
    if len(labels) <= 2:
        return [], fqdn
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        return labels[:-3], ".".join(labels[-3:])
    return labels[:-2], last_two


@lru_cache(maxsize=200_000)
def split_domain(fqdn: str):
    """
    Split a fully-qualified domain name into (subdomain_labels, registrable_domain).

    Example:
        "4a6f.tunnel.evil-corp.net" -> (["4a6f", "tunnel"], "evil-corp.net")
        "www.google.com"            -> (["www"], "google.com")
        "google.com"                -> ([], "google.com")
        "vpn.example.co.uk"         -> (["vpn"], "example.co.uk")
        "mail.gov.in"               -> (["mail"], "gov.in")   # public suffix
    """
    fqdn = (fqdn or "").rstrip(".").lower().strip()
    if not fqdn:
        return [], ""

    # IP addresses are not domains; keep them intact so evidence is readable.
    try:
        ipaddress.ip_address(fqdn)
        return [], fqdn
    except ValueError:
        pass

    if _EXTRACT is not None:
        ext = _EXTRACT(fqdn)
        if ext.suffix and ext.domain:
            sub = ext.subdomain.split(".") if ext.subdomain else []
            return sub, f"{ext.domain}.{ext.suffix}"
        if ext.suffix and not ext.domain:
            # The name IS a public suffix (mail.gov.in). There is no eTLD+1;
            # fall back to the heuristic so the host is still groupable.
            return _fallback_split(fqdn)

    return _fallback_split(fqdn)


def registrable_domain(fqdn: str) -> str:
    """Convenience wrapper: just the eTLD+1 (registrable domain)."""
    return split_domain(fqdn)[1]


def second_level_label(fqdn: str) -> str:
    """The label immediately left of the public suffix ('' if none)."""
    reg = registrable_domain(fqdn)
    return reg.split(".")[0] if reg else ""


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def is_allowlisted(fqdn: str, allowlist) -> bool:
    """True when the FQDN or its registrable domain is allowlisted."""
    fqdn = (fqdn or "").lower().rstrip(".")
    if not fqdn:
        return False
    allow = {str(a).lower().rstrip(".") for a in allowlist}
    return fqdn in allow or registrable_domain(fqdn) in allow


# ---------------------------------------------------------------------------
# Shannon entropy
# ---------------------------------------------------------------------------
def shannon_entropy(s: str) -> float:
    """
    Shannon entropy in bits/character of a string - a measure of how
    'random-looking' its character distribution is.

    Human-chosen words (google, microsoft, github) draw from a small set of
    recurring English letter patterns, so they sit in a low-to-moderate
    entropy band (roughly 2.5-3.5 bits/char). Algorithmically generated
    strings tend to spread evenly across the alphabet, pushing entropy
    towards log2(26) ~= 4.7 for lowercase letters (higher still if digits
    are mixed in). It's a cheap, fast first signal - not proof on its own,
    which is why the DGA detector also looks at n-gram rarity.
    """
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


# ---------------------------------------------------------------------------
# Levenshtein (edit) distance
# ---------------------------------------------------------------------------
def levenshtein(a: str, b: str) -> int:
    """
    Minimum number of single-character insertions, deletions or
    substitutions needed to turn `a` into `b`.

    Used by the typosquat detector to find domains that are one or two
    edits away from a watched brand (paypa1.com vs paypal.com).
    Implemented from scratch (pure Python, O(len(a) * len(b)) time,
    O(min(len(a), len(b))) space) so the project has no dependency on a
    compiled Levenshtein package.
    """
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)

    prev_row = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr_row = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr_row[j] = min(
                prev_row[j] + 1,        # deletion
                curr_row[j - 1] + 1,    # insertion
                prev_row[j - 1] + cost,  # substitution
            )
        prev_row = curr_row
    return prev_row[-1]


# ---------------------------------------------------------------------------
# Homoglyph / leetspeak normalisation (typosquat v2)
# ---------------------------------------------------------------------------
_HOMOGLYPHS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "9": "g", "@": "a", "$": "s", "!": "i", "|": "l",
})


def normalise_homoglyphs(label: str) -> str:
    """Fold common leetspeak / homoglyph substitutions to ASCII letters.

    ``paypa1`` -> ``paypal``; ``micr0soft`` -> ``microsoft``.  Multi-character
    substitutions (rn -> m, vv -> w) are applied after the character map.
    """
    folded = (label or "").lower().translate(_HOMOGLYPHS)
    return folded.replace("rn", "m").replace("vv", "w")


# ---------------------------------------------------------------------------
# Severity scoring
# ---------------------------------------------------------------------------
def severity_label(score: float) -> str:
    """Map a 0-100 numeric severity score to a category used throughout the UI."""
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

SEVERITY_COLORS = {
    "Critical": "#C2453D",
    "High": "#D97A3F",
    "Medium": "#D4A94A",
    "Low": "#4A9B7F",
}
