"""iOS Mach-O binary security flag analysis (PIE, NX, ARC, stack canary, encrypted).

Uses `lief` to inspect the main app binary (CFBundleExecutable). Returns a list
of finding dicts with severity + remediation suitable for direct rendering.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


def _new(severity: str, rule: str, title: str, description: str,
         cwe: str = "", remediation: str = "") -> dict[str, Any]:
    return {
        "rule": rule, "severity": severity, "title": title,
        "description": description, "cwe": cwe, "remediation": remediation,
    }


def analyze_binary(binary_path: Path) -> dict[str, Any]:
    """Inspect a Mach-O binary. Returns {"flags": {...}, "findings": [...]}."""
    result: dict[str, Any] = {"flags": {}, "findings": [], "errors": []}
    if not binary_path or not binary_path.is_file():
        result["errors"].append(f"binary missing: {binary_path}")
        return result

    try:
        import lief
    except ImportError as e:
        result["errors"].append(f"lief import failed: {e}")
        return result

    try:
        fat = lief.MachO.parse(str(binary_path))
    except Exception as e:
        result["errors"].append(f"lief parse failed: {e}")
        return result
    if fat is None:
        result["errors"].append("lief parse returned None")
        return result

    binaries = list(fat) if hasattr(fat, "__iter__") else [fat]
    if not binaries:
        result["errors"].append("no architectures in fat binary")
        return result

    # Use the first arch — flags are typically consistent across arches.
    b = binaries[0]
    flags: dict[str, Any] = {}

    # PIE
    try:
        header = b.header
        flag_value = int(header.flags) if hasattr(header, "flags") else 0
        # MH_PIE = 0x00200000
        flags["pie"] = bool(flag_value & 0x00200000)
        # MH_NO_HEAP_EXECUTION = 0x01000000 — most modern binaries set this
        flags["no_heap_exec"] = bool(flag_value & 0x01000000)
        # MH_ALLOW_STACK_EXECUTION = 0x00020000 (BAD if set)
        flags["allow_stack_exec"] = bool(flag_value & 0x00020000)
    except Exception as e:
        result["errors"].append(f"header flags: {e}")

    # Stack canary — look for symbol __stack_chk_guard / __stack_chk_fail
    try:
        sym_names = {s.name for s in b.symbols}
        flags["stack_canary"] = (
            "___stack_chk_guard" in sym_names
            or "___stack_chk_fail" in sym_names
            or "_stack_chk_guard" in sym_names
        )
    except Exception as e:
        result["errors"].append(f"symbols: {e}")
        flags["stack_canary"] = None

    # ARC — look for objc_release / objc_retain
    try:
        sym_names = sym_names if 'sym_names' in locals() else {s.name for s in b.symbols}
        flags["arc"] = any(
            n in sym_names
            for n in ("_objc_release", "_objc_retain", "_objc_autorelease",
                      "_objc_storeStrong")
        )
    except Exception as e:
        result["errors"].append(f"arc check: {e}")
        flags["arc"] = None

    # Encryption — LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64 with cryptid != 0
    try:
        encrypted = False
        for cmd in b.commands:
            if "ENCRYPTION_INFO" in str(getattr(cmd, "command", "")):
                cryptid = getattr(cmd, "crypt_id", 0)
                if cryptid:
                    encrypted = True
                    break
        flags["encrypted"] = encrypted
    except Exception as e:
        result["errors"].append(f"encryption: {e}")
        flags["encrypted"] = None

    # RPATH presence (can broaden dylib search path)
    try:
        rpaths: list[str] = []
        for cmd in b.commands:
            if "RPATH" in str(getattr(cmd, "command", "")):
                p = getattr(cmd, "path", None)
                if p:
                    rpaths.append(str(p))
        flags["rpaths"] = rpaths
    except Exception as e:
        result["errors"].append(f"rpath: {e}")
        flags["rpaths"] = []

    result["flags"] = flags

    # ----- Findings derived from flags -----
    if flags.get("pie") is False:
        result["findings"].append(_new(
            "high", "ios_binary_no_pie", "PIE (Position Independent Executable) 미적용",
            "ASLR이 무력화되어 메모리 주소가 예측 가능합니다.",
            cwe="CWE-119",
            remediation="Xcode에서 -fPIE 활성화 (기본값) — 비활성화한 적이 없는지 확인.",
        ))
    if flags.get("allow_stack_exec"):
        result["findings"].append(_new(
            "high", "ios_binary_stack_exec", "스택 실행 허용",
            "MH_ALLOW_STACK_EXECUTION 플래그가 설정되어 스택 영역에서 코드 실행이 가능합니다.",
            cwe="CWE-119",
            remediation="해당 플래그 제거.",
        ))
    if flags.get("stack_canary") is False:
        result["findings"].append(_new(
            "medium", "ios_binary_no_stack_canary", "스택 카나리 부재",
            "스택 버퍼 오버플로우 보호가 없습니다.",
            cwe="CWE-121",
            remediation="-fstack-protector-strong 컴파일러 옵션 활성화.",
        ))
    if flags.get("arc") is False:
        result["findings"].append(_new(
            "low", "ios_binary_no_arc", "ARC 미사용",
            "Automatic Reference Counting을 사용하지 않아 use-after-free / 이중 해제 위험.",
            cwe="CWE-415",
            remediation="ARC 활성화 또는 신중한 메모리 관리 검토.",
        ))
    if flags.get("encrypted") is False:
        # App Store에서 자동 암호화되지만, 외부 배포용 빌드는 암호화되지 않을 수 있음
        result["findings"].append(_new(
            "info", "ios_binary_not_encrypted", "바이너리 미암호화",
            "App Store 배포 시 자동 암호화되지만, 현재 바이너리는 평문입니다 (사이드로드 / TestFlight / Enterprise 빌드).",
            cwe="",
            remediation="App Store 배포 빌드면 정상. 그 외엔 민감 로직이 노출됩니다.",
        ))
    if flags.get("rpaths"):
        result["findings"].append(_new(
            "low", "ios_binary_has_rpath", "RPATH 사용",
            f"LC_RPATH가 설정되어 있어 ({len(flags['rpaths'])}개) 동적 라이브러리 검색 경로가 확장됩니다. dylib hijacking 경로 확인 필요.",
            cwe="CWE-426",
            remediation="rpath가 의도된 것인지, 신뢰되지 않은 경로를 포함하지 않는지 확인.",
        ))

    return result
