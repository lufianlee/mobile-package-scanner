"""Detection of hardcoded keystores / certificates / private keys shipped in the package."""
from __future__ import annotations

from pathlib import Path
from typing import Any

# Extensions that almost certainly carry crypto material
KEYSTORE_EXTS = {".jks", ".bks", ".keystore", ".p12", ".pfx"}
CERT_EXTS = {".cer", ".crt", ".pem", ".der"}
KEY_EXTS = {".key", ".pri", ".priv"}
PUBKEY_EXTS = {".pub", ".pubkey"}
SECRET_EXTS = {".enc"}

ALL_EXTS = (KEYSTORE_EXTS | CERT_EXTS | KEY_EXTS | PUBKEY_EXTS | SECRET_EXTS)


def detect(extract_root: Path) -> dict[str, Any]:
    """Walk extracted package contents and classify any files matching crypto extensions."""
    out: dict[str, Any] = {
        "keystores": [], "certificates": [], "private_keys": [],
        "public_keys": [], "encrypted": [], "errors": [],
    }
    if not extract_root.is_dir():
        out["errors"].append(f"missing dir: {extract_root}")
        return out

    for p in extract_root.rglob("*"):
        try:
            if not p.is_file():
                continue
            ext = p.suffix.lower()
            if ext not in ALL_EXTS:
                continue
            try:
                rel = str(p.relative_to(extract_root))
            except ValueError:
                rel = str(p)
            entry = {"path": rel, "size_bytes": p.stat().st_size}
            if ext in KEYSTORE_EXTS:
                out["keystores"].append(entry)
            elif ext in CERT_EXTS:
                out["certificates"].append(entry)
            elif ext in KEY_EXTS:
                out["private_keys"].append(entry)
            elif ext in PUBKEY_EXTS:
                out["public_keys"].append(entry)
            elif ext in SECRET_EXTS:
                out["encrypted"].append(entry)
        except OSError as e:
            out["errors"].append(f"{p}: {e}")

    return out


def findings_from(detected: dict[str, Any]) -> list[dict]:
    findings: list[dict] = []
    if detected.get("keystores"):
        findings.append({
            "rule": "hardcoded_keystore",
            "severity": "high",
            "title": f"패키지에 키스토어 파일 포함 ({len(detected['keystores'])}개)",
            "description": "JKS/BKS/P12 등 키스토어가 앱과 함께 배포됨. 비밀번호가 코드에 있다면 추출 가능.",
            "cwe": "CWE-798",
            "evidence": [k["path"] for k in detected["keystores"]],
            "remediation": "민감 키는 KMS / Keychain / Keystore 등에서 런타임 조회.",
        })
    if detected.get("private_keys"):
        findings.append({
            "rule": "hardcoded_private_key",
            "severity": "critical",
            "title": f"개인키 파일 포함 ({len(detected['private_keys'])}개)",
            "description": "패키지 내 개인키 — 누구나 추출 가능.",
            "cwe": "CWE-798",
            "evidence": [k["path"] for k in detected["private_keys"]],
            "remediation": "개인키는 절대 클라이언트 번들에 포함하지 말 것.",
        })
    if detected.get("encrypted"):
        findings.append({
            "rule": "encrypted_blobs_present",
            "severity": "info",
            "title": f"암호화된 데이터 블롭 포함 ({len(detected['encrypted'])}개)",
            "description": "복호화 키가 코드에 있다면 분석 후 평문 추출 가능.",
            "cwe": "",
            "evidence": [k["path"] for k in detected["encrypted"]],
            "remediation": "키 도출 방식·KDF 강도 검토.",
        })
    return findings
