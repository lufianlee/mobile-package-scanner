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
            # noisy filter — drop obvious package/version-looking false matches
            if not v.startswith(("0.", "1.", "2.", "3."))
            and len(v) <= 253
        ],
    }
