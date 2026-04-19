"""Hardcoded URL / email / IP / domain extraction from text/strings.

Designed to run after file extraction and DEX/Mach-O string extraction so we
can produce an aggregated network-indicator inventory the analyst can pivot on.
"""
from __future__ import annotations

import logging
import re
from collections import Counter
from typing import Iterable
from urllib.parse import urlparse

log = logging.getLogger(__name__)

try:
    import tldextract
    # Use cache_dir=False to avoid writing inside the package directory.
    _TLD = tldextract.TLDExtract(cache_dir=False, fallback_to_snapshot=True)
except ImportError:
    _TLD = None

# Suffixes that LOOK like TLDs but are file extensions / common identifiers
# popping out of source code (especially Kotlin/Java/iOS imports).
_FALSE_DOMAIN_SUFFIXES = frozenset({
    # Source-code file extensions
    "kt", "kts", "java", "swift", "py", "js", "ts", "jsx", "tsx", "mjs",
    "html", "htm", "xhtml", "xml", "json", "yaml", "yml", "toml", "ini",
    "md", "markdown", "txt", "log", "csv", "tsv",
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "tif", "tiff",
    "css", "less", "scss", "sass",
    "h", "hpp", "m", "mm", "c", "cpp", "cxx", "cc",
    "go", "rs", "rb", "php", "sh", "bat", "ps1", "pl", "lua",
    "dll", "so", "dylib", "jar", "aar", "zip", "war", "exe", "apk", "ipa",
    "class", "smali", "dex", "kotlin", "groovy", "gradle", "pro",
    "xcassets", "xib", "storyboard", "plist", "entitlements", "pbxproj",
    # Common identifier suffixes from android* / kotlinx* packages
    "android", "androidx", "compose", "kotlin", "kotlinx", "java", "javax",
    "ext", "extra", "tmp", "bak", "backup", "old", "cache", "data", "lib",
    "internal", "ui", "view", "model", "service", "util", "utils",
    "common", "api", "impl", "factory", "platform", "auth", "request",
    "response", "client", "server", "test", "debug", "release", "main",
    "build", "manifest", "android.kt", "kt.bin",
})

# Java/Kotlin package prefixes that are obviously not network domains
_PACKAGE_PREFIXES = (
    "com.android.", "androidx.", "kotlin.", "kotlinx.", "java.", "javax.",
    "android.", "org.jetbrains.", "com.google.android.",
    "com.intellij.", "com.fasterxml.", "scala.", "groovy.", "io.netty.",
)


def _is_real_domain(value: str) -> bool:
    """Reject source-code identifiers that masquerade as domains."""
    v = value.lower()
    if "." not in v or len(v) < 4 or len(v) > 253:
        return False
    if v.startswith(_PACKAGE_PREFIXES):
        return False
    parts = v.split(".")
    suffix = parts[-1]
    if suffix in _FALSE_DOMAIN_SUFFIXES:
        return False
    if not suffix.isalpha() or len(suffix) > 24:
        return False
    # tldextract verifies the suffix is a real public-suffix-list entry.
    if _TLD is not None:
        try:
            ext = _TLD(v)
            if not ext.suffix or not ext.domain:
                return False
        except Exception:
            return False
    return True

URL_RE = re.compile(
    r'https?://[A-Za-z0-9._~%+\-/?#\[\]@!$&\'()*,;=:]+',
    re.IGNORECASE,
)
EMAIL_RE = re.compile(
    r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}',
)
IPV4_RE = re.compile(
    r'\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b',
)
DOMAIN_RE = re.compile(
    r'\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b',
    re.IGNORECASE,
)

PRIVATE_IP_PATTERNS = (
    re.compile(r'^10\.'),
    re.compile(r'^192\.168\.'),
    re.compile(r'^172\.(?:1[6-9]|2\d|3[01])\.'),
    re.compile(r'^127\.'),
    re.compile(r'^169\.254\.'),
    re.compile(r'^0\.'),
    re.compile(r'^255\.255\.255\.255$'),
)


def _is_private_ip(ip: str) -> bool:
    return any(p.match(ip) for p in PRIVATE_IP_PATTERNS)


def extract_indicators(
    corpus: Iterable[str] | Iterable[tuple[str, str]],
) -> dict[str, list[dict]]:
    """Extract URL / email / IP / domain inventories from strings.

    Accepts either:
      - a flat iterable of strings, OR
      - an iterable of (source_label, string) tuples for source-file tracking.

    Returns:
        {
          "urls":   [{"value": ..., "host": ..., "scheme": ..., "count": int,
                      "sources": [...]}, ...],
          "emails": [{"value": ..., "domain": ..., "count": int, "sources": [...]}, ...],
          "ips":    [{"value": ..., "private": bool, "count": int, "sources": [...]}, ...],
          "domains":[{"value": ..., "tld": ..., "count": int, "sources": [...]}, ...],
        }
    """
    urls: Counter = Counter()
    emails: Counter = Counter()
    ips: Counter = Counter()
    domains: Counter = Counter()
    url_src: dict[str, set[str]] = {}
    email_src: dict[str, set[str]] = {}
    ip_src: dict[str, set[str]] = {}
    domain_src: dict[str, set[str]] = {}

    for item in corpus:
        if isinstance(item, tuple):
            label, s = item
        else:
            label, s = "", item
        if not s:
            continue
        try:
            for m in URL_RE.finditer(s):
                v = m.group(0)
                urls[v] += 1
                if label:
                    url_src.setdefault(v, set()).add(label)
            for m in EMAIL_RE.finditer(s):
                v = m.group(0)
                emails[v] += 1
                if label:
                    email_src.setdefault(v, set()).add(label)
            for m in IPV4_RE.finditer(s):
                v = m.group(0)
                ips[v] += 1
                if label:
                    ip_src.setdefault(v, set()).add(label)
            for m in DOMAIN_RE.finditer(s):
                v = m.group(0).lower()
                domains[v] += 1
                if label:
                    domain_src.setdefault(v, set()).add(label)
        except (re.error, MemoryError) as e:
            log.debug("indicator extraction error: %s", e)

    # Subtract URL hosts from domains so we don't double-count
    for u in list(urls.keys()):
        try:
            host = urlparse(u).hostname
        except ValueError:
            continue
        if host and host in domains:
            domains[host] = max(0, domains[host] - urls[u])
            if domains[host] == 0:
                del domains[host]

    return {
        "urls": [
            {
                "value": v,
                "host": (urlparse(v).hostname or "") if v else "",
                "scheme": (urlparse(v).scheme or "") if v else "",
                "count": c,
                "sources": sorted(url_src.get(v, []))[:10],
            }
            for v, c in urls.most_common()
        ],
        "emails": [
            {"value": v, "domain": v.split("@", 1)[1], "count": c,
             "sources": sorted(email_src.get(v, []))[:10]}
            for v, c in emails.most_common()
        ],
        "ips": [
            {"value": v, "private": _is_private_ip(v), "count": c,
             "sources": sorted(ip_src.get(v, []))[:10]}
            for v, c in ips.most_common()
        ],
        "domains": [
            {
                "value": v,
                "tld": v.rsplit(".", 1)[-1] if "." in v else "",
                "count": c,
                "sources": sorted(domain_src.get(v, []))[:10],
            }
            for v, c in domains.most_common()
            if _is_real_domain(v)
        ],
    }
