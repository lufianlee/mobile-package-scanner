"""App-link (Digital Asset Links) verification.

For each Browsable activity that declares android:autoVerify="true", the OS
fetches https://<host>/.well-known/assetlinks.json and matches the package +
SHA-256 cert fingerprint. We replicate that fetch (opt-in, behind
APKA_APPLINK_VERIFY env var) so the analyst can see if the host is configured
correctly.

Network is optional and disabled by default to keep scans hermetic.
"""
from __future__ import annotations

import json
import logging
import socket
import ssl
import urllib.error
import urllib.request
from typing import Any

from app.config import settings

try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    _SSL_CTX = ssl.create_default_context()

log = logging.getLogger(__name__)

ASSETLINKS_PATH = "/.well-known/assetlinks.json"
TIMEOUT = 5  # seconds


def _fetch(host: str) -> tuple[int, list | None, str]:
    """Return (http_status, parsed_json_or_none, error_message)."""
    url = f"https://{host}{ASSETLINKS_PATH}"
    req = urllib.request.Request(url, headers={"User-Agent": "apka-applink/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=_SSL_CTX) as resp:
            status = resp.status
            body = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
            try:
                return status, json.loads(body), ""
            except json.JSONDecodeError as e:
                return status, None, f"invalid JSON: {e}"
    except urllib.error.HTTPError as e:
        return e.code, None, f"HTTP {e.code}"
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as e:
        return 0, None, f"network: {e}"


def verify(deep_links: list[dict[str, Any]],
           package_name: str,
           cert_sha256_hex_colon: str = "") -> list[dict[str, Any]]:
    """For each autoVerify-enabled deep link host, fetch assetlinks.json and check.

    Returns one report dict per (host, deep-link entry).
    Disabled unless settings.applink_verify is True.
    """
    if not settings.applink_verify:
        return []

    findings: list[dict[str, Any]] = []
    seen_hosts: set[str] = set()
    for d in deep_links:
        if not d.get("auto_verify"):
            continue
        for host in d.get("hosts", []) or []:
            if not host or host in seen_hosts:
                continue
            seen_hosts.add(host)
            status, payload, err = _fetch(host)

            entry: dict[str, Any] = {
                "host": host,
                "activity": d.get("activity", ""),
                "http_status": status,
                "package_present": False,
                "fingerprint_match": False,
                "fingerprint_count": 0,
                "error": err,
            }

            if isinstance(payload, list) and package_name:
                for stmt in payload:
                    if not isinstance(stmt, dict):
                        continue
                    target = stmt.get("target", {}) or {}
                    if target.get("namespace") != "android_app":
                        continue
                    if target.get("package_name") == package_name:
                        entry["package_present"] = True
                        fps = target.get("sha256_cert_fingerprints", []) or []
                        entry["fingerprint_count"] = len(fps)
                        if cert_sha256_hex_colon:
                            wanted = cert_sha256_hex_colon.upper().replace(" ", "")
                            for fp in fps:
                                if isinstance(fp, str) and \
                                        fp.upper().replace(" ", "") == wanted:
                                    entry["fingerprint_match"] = True
                                    break
                        break

            # Severity heuristic
            if err or status >= 400:
                entry["severity"] = "high"
                entry["title"] = f"{host}: assetlinks.json fetch 실패 ({err or status})"
            elif not entry["package_present"]:
                entry["severity"] = "high"
                entry["title"] = f"{host}: assetlinks.json에 패키지 매칭 없음"
            elif cert_sha256_hex_colon and not entry["fingerprint_match"]:
                entry["severity"] = "high"
                entry["title"] = f"{host}: 서명 SHA-256 불일치"
            else:
                entry["severity"] = "info"
                entry["title"] = f"{host}: assetlinks 검증 통과"
            findings.append(entry)
    return findings
