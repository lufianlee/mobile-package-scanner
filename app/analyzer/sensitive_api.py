"""DEX-string-based sensitive API usage detection.

This is a lightweight signal layer that catches usages even when source isn't
extractable. Each match becomes a finding with severity + remediation hint.
"""
from __future__ import annotations

from typing import Any, Iterable

# (matcher, rule, severity, title, cwe, remediation)
RULES: list[tuple[str, str, str, str, str, str]] = [
    # Code execution
    ("Ljava/lang/Runtime;->exec",
     "api_runtime_exec", "warning",
     "Runtime.exec() 호출", "CWE-78",
     "사용자 입력으로 명령을 만들지 말 것; ProcessBuilder 사용 시 인자 분리."),
    ("dalvik/system/DexClassLoader",
     "api_dynamic_dex_load", "warning",
     "DexClassLoader 동적 코드 로드", "CWE-470",
     "원격 다운로드 코드 실행 금지; 무결성 검증 필수."),
    ("dalvik/system/PathClassLoader",
     "api_dynamic_path_load", "info",
     "PathClassLoader 동적 코드 로드", "CWE-470", ""),
    ("dalvik/system/InMemoryDexClassLoader",
     "api_inmemory_dex_load", "warning",
     "InMemoryDexClassLoader (메모리상 코드 로드)", "CWE-470", ""),
    # Reflection
    ("Ljava/lang/reflect/Method;->invoke",
     "api_reflection_invoke", "info",
     "리플렉션 호출", "CWE-470", ""),
    # WebView bridge
    ("addJavascriptInterface",
     "api_webview_jsbridge", "high",
     "WebView ↔ Java 브리지", "CWE-749",
     "@JavascriptInterface 노출 메서드 최소화, 입력 검증."),
    # Crypto (weak)
    ("Cipher.getInstance",
     "api_cipher_get_instance", "info",
     "Cipher.getInstance 사용 — 알고리즘 약함 여부 코드 확인 필요", "CWE-327", ""),
    # File / Storage
    ("MODE_WORLD_READABLE",
     "api_world_readable", "high",
     "MODE_WORLD_READABLE 사용", "CWE-276",
     "Context.MODE_PRIVATE로 변경; 외부 공유는 ContentProvider 사용."),
    ("MODE_WORLD_WRITEABLE",
     "api_world_writeable", "high",
     "MODE_WORLD_WRITEABLE 사용", "CWE-276", ""),
    # Telephony / SMS
    ("Landroid/telephony/SmsManager;",
     "api_sms_manager", "info",
     "SmsManager 사용 (SMS 전송)", "", ""),
    ("getDeviceId",
     "api_get_device_id", "info",
     "TelephonyManager.getDeviceId / IMEI 수집", "CWE-359",
     "ANDROID_ID / 광고 ID 등 비식별 식별자 사용 권장."),
    ("getSubscriberId",
     "api_get_subscriber_id", "info",
     "IMSI 조회 (getSubscriberId)", "CWE-359", ""),
    ("getSimSerialNumber",
     "api_get_sim_serial", "info",
     "SIM 시리얼 조회", "CWE-359", ""),
    # Clipboard
    ("ClipboardManager",
     "api_clipboard", "info",
     "ClipboardManager 접근", "CWE-200", ""),
    # Root / debugger detection
    ("/system/xbin/su",
     "api_root_su_path", "info",
     "su 바이너리 경로 참조 (root 검사 또는 root 활용)", "", ""),
    ("isDebuggerConnected",
     "api_debugger_check", "info",
     "isDebuggerConnected 호출 (anti-debug)", "", ""),
    # Backup / device admin
    ("BIND_DEVICE_ADMIN",
     "api_bind_device_admin", "warning",
     "DeviceAdminReceiver 사용", "CWE-269",
     "악성 앱이 자주 사용하는 권한; 정당성 검토."),
    # Hardcoded crypto keywords
    (".getBytes(\"UTF-8\")",
     "api_getbytes_default_charset", "info",
     "getBytes 호출 (charset 명시 확인)", "", ""),
    # SSL pinning libs
    ("okhttp3/CertificatePinner",
     "api_okhttp_cert_pinning", "info",
     "OkHttp CertificatePinner 사용 (좋음)", "", ""),
    ("javax/net/ssl/SSLSocket",
     "api_sslsocket_use", "info",
     "SSLSocket 직접 사용 — 검증 누락 위험", "CWE-295", ""),
    # Integrity / anti-tampering
    ("com/google/android/play/core/integrity",
     "api_play_integrity", "info",
     "Play Integrity API 사용 (무결성 검증, 권장)", "",
     "현행 API. 서버측 토큰 검증이 제대로 구현됐는지 확인."),
    ("com/google/android/gms/safetynet",
     "api_safetynet", "info",
     "SafetyNet Attestation 사용 (deprecated, Play Integrity로 이관 필요)",
     "", "2024년부터 단계적 종료. Play Integrity API로 마이그레이션."),
    ("android/security/keystore/StrongBoxUnavailableException",
     "api_strongbox_aware", "info",
     "StrongBox(HW-backed keystore) 인지 코드",
     "", "HW-backed 키 보호가 가능한 기기에서 강한 보안 제공."),
    # Play Billing / purchase flow
    ("com/android/billingclient/api",
     "api_play_billing", "info",
     "Google Play Billing Library 사용",
     "", "서버 측 영수증 검증이 구현됐는지 확인."),
    # Biometric / Auth
    ("androidx/biometric/BiometricPrompt",
     "api_biometric_prompt", "info",
     "BiometricPrompt 사용 (AndroidX, 권장)", "", ""),
    ("android/hardware/fingerprint/FingerprintManager",
     "api_fingerprint_legacy", "warning",
     "Legacy FingerprintManager 사용 (deprecated; BiometricPrompt로 교체 필요)",
     "CWE-1104", "androidx.biometric 라이브러리 사용 권장."),
    # Accessibility / overlay abuse indicators
    ("android/accessibilityservice/AccessibilityService",
     "api_accessibility_service", "warning",
     "AccessibilityService 사용 — 악성 앱의 대표적 남용 포인트",
     "CWE-269", "정당성 검토 + BIND_ACCESSIBILITY_SERVICE 권한 확인."),
    ("TYPE_APPLICATION_OVERLAY",
     "api_overlay_window", "warning",
     "SYSTEM_ALERT_WINDOW 오버레이 사용",
     "CWE-1021", "Tapjacking / overlay 공격 대상. 정당성 검토."),
    # Dynamic delivery / feature split
    ("com/google/android/play/core/splitinstall",
     "api_split_install", "info",
     "Play Feature Delivery (동적 모듈 로드)",
     "", "동적 모듈 서명 검증 체인 확인."),
    # Deep-link processing entry points
    ("getIntent\\(\\)\\.getData",
     "api_intent_getdata", "info",
     "Intent.getData() 호출 — 딥링크 데이터 처리 진입점",
     "CWE-20", "URI 검증/validation 로직 존재 여부 확인."),
]


def detect(strings: Iterable[str]) -> list[dict[str, Any]]:
    """Match RULES against any iterable of strings (e.g. DEX printable strings)."""
    text = "\n".join(s for s in strings if s)
    out: list[dict[str, Any]] = []
    for needle, rule, severity, title, cwe, remediation in RULES:
        if needle in text:
            out.append({
                "rule": rule,
                "severity": severity,
                "title": title,
                "needle": needle,
                "cwe": cwe,
                "remediation": remediation,
            })
    return out
