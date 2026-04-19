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


def extract_indicators(corpus: Iterable[str]) -> dict[str, list[dict]]:
    """Extract URL / email / IP / domain inventories from a stream of strings.

    Returns:
        {
          "urls":   [{"value": ..., "host": ..., "scheme": ..., "count": int}, ...],
          "emails": [{"value": ..., "domain": ..., "count": int}, ...],
          "ips":    [{"value": ..., "private": bool, "count": int}, ...],
          "domains":[{"value": ..., "tld": ..., "count": int}, ...],
        }
    """
    urls = Counter()
    emails = Counter()
    ips = Counter()
    domains = Counter()

    for s in corpus:
        if not s:
            continue
        try:
            for m in URL_RE.finditer(s):
                urls[m.group(0)] += 1
            for m in EMAIL_RE.finditer(s):
                emails[m.group(0)] += 1
            for m in IPV4_RE.finditer(s):
                ips[m.group(0)] += 1
            for m in DOMAIN_RE.finditer(s):
                domains[m.group(0).lower()] += 1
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
            }
            for v, c in urls.most_common()
        ],
        "emails": [
            {"value": v, "domain": v.split("@", 1)[1], "count": c}
            for v, c in emails.most_common()
        ],
        "ips": [
            {"value": v, "private": _is_private_ip(v), "count": c}
            for v, c in ips.most_common()
        ],
        "domains": [
            {
                "value": v,
                "tld": v.rsplit(".", 1)[-1] if "." in v else "",
                "count": c,
            }
            for v, c in domains.most_common()
            # noisy filter — drop obvious package/version-looking false matches
            if not v.startswith(("0.", "1.", "2.", "3."))
            and len(v) <= 253
        ],
    }
