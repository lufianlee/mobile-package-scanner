"""Android signing certificate analysis.

Extracts V1/V2/V3 signature scheme presence, certificate fingerprints
(SHA-1 / SHA-256), signature algorithm, validity, subject/issuer, and flags
the well-known Android debug certificate.
"""
from __future__ import annotations

import hashlib
import logging
from typing import Any

log = logging.getLogger(__name__)

# Android debug keystore default cert subject
DEBUG_CERT_MARKERS = (
    "CN=Android Debug",
    "O=Android",
    "C=US",
)


def _hex_fp(data: bytes, algo: str) -> str:
    h = hashlib.new(algo)
    h.update(data)
    return ":".join(f"{b:02X}" for b in h.digest())


def analyze_certificates(apk_path: str) -> dict[str, Any]:
    """Return a dict of signing-cert info using androguard.

    Schema:
        {
          "v1_signed": bool, "v2_signed": bool, "v3_signed": bool,
          "certificates": [
             {"subject": str, "issuer": str, "serial": str,
              "not_before": str, "not_after": str,
              "signature_algorithm": str, "public_key_algorithm": str,
              "sha1": str, "sha256": str,
              "is_debug_cert": bool, "weak_hash": bool}
          ],
          "errors": [...],
        }
    """
    info: dict[str, Any] = {
        "v1_signed": False, "v2_signed": False, "v3_signed": False,
        "certificates": [],
        "errors": [],
    }
    try:
        from androguard.core.apk import APK
    except ImportError as e:
        info["errors"].append(f"androguard import failed: {e}")
        return info

    try:
        a = APK(apk_path)
    except Exception as e:
        info["errors"].append(f"APK open failed: {e}")
        return info

    for scheme_attr, key in (
        ("is_signed_v1", "v1_signed"),
        ("is_signed_v2", "v2_signed"),
        ("is_signed_v3", "v3_signed"),
    ):
        try:
            info[key] = bool(getattr(a, scheme_attr)())
        except Exception as e:
            info["errors"].append(f"{scheme_attr}: {e}")

    cert_entries: list[bytes] = []
    for getter_name in ("get_certificates_der_v3", "get_certificates_der_v2", "get_certificates_der_v1"):
        try:
            getter = getattr(a, getter_name, None)
            if getter is None:
                continue
            for der in getter() or []:
                if der and der not in cert_entries:
                    cert_entries.append(der)
        except Exception as e:
            info["errors"].append(f"{getter_name}: {e}")

    # Fallback: get_certificates() may return parsed objects
    if not cert_entries:
        try:
            for cert in a.get_certificates() or []:
                der = getattr(cert, "dump", lambda: None)()
                if der:
                    cert_entries.append(der)
        except Exception as e:
            info["errors"].append(f"get_certificates: {e}")

    for der in cert_entries:
        entry: dict[str, Any] = {
            "sha1": _hex_fp(der, "sha1"),
            "sha256": _hex_fp(der, "sha256"),
            "subject": "", "issuer": "", "serial": "",
            "not_before": "", "not_after": "",
            "signature_algorithm": "", "public_key_algorithm": "",
            "is_debug_cert": False, "weak_hash": False,
        }
        try:
            from asn1crypto import x509  # androguard ships this
            cert = x509.Certificate.load(der)
            tbs = cert["tbs_certificate"]
            entry["subject"] = cert.subject.human_friendly
            entry["issuer"] = cert.issuer.human_friendly
            entry["serial"] = format(cert.serial_number, "x")
            entry["not_before"] = str(tbs["validity"]["not_before"].native)
            entry["not_after"] = str(tbs["validity"]["not_after"].native)
            entry["signature_algorithm"] = cert.signature_algo
            entry["public_key_algorithm"] = cert.public_key.algorithm
            algo = (cert.signature_algo or "").lower()
            if any(weak in algo for weak in ("md2", "md5", "sha1")):
                entry["weak_hash"] = True
            subj = entry["subject"]
            if all(m in subj for m in DEBUG_CERT_MARKERS):
                entry["is_debug_cert"] = True
        except Exception as e:
            info["errors"].append(f"cert parse: {e}")
        info["certificates"].append(entry)

    return info
