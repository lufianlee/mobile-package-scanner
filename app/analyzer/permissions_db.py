"""Android permission classification (built-in starter database).

Maps `android.permission.*` and a few Google Services / vendor permissions to
{level, short_description}. Level mirrors the AOSP protectionLevel taxonomy:
    dangerous | normal | signature | signatureOrSystem | unknown

This is intentionally a static dict (no network calls). Extend as needed.
"""
from __future__ import annotations

from typing import Any

PERMISSION_DB: dict[str, dict[str, str]] = {
    # --- runtime / dangerous ---
    "android.permission.READ_CONTACTS": {"level": "dangerous", "info": "주소록 읽기"},
    "android.permission.WRITE_CONTACTS": {"level": "dangerous", "info": "주소록 쓰기"},
    "android.permission.GET_ACCOUNTS": {"level": "dangerous", "info": "기기 계정 목록 조회"},
    "android.permission.READ_CALENDAR": {"level": "dangerous", "info": "캘린더 읽기"},
    "android.permission.WRITE_CALENDAR": {"level": "dangerous", "info": "캘린더 쓰기"},
    "android.permission.CAMERA": {"level": "dangerous", "info": "카메라 사용"},
    "android.permission.RECORD_AUDIO": {"level": "dangerous", "info": "마이크 녹음"},
    "android.permission.ACCESS_FINE_LOCATION": {"level": "dangerous", "info": "정밀 위치"},
    "android.permission.ACCESS_COARSE_LOCATION": {"level": "dangerous", "info": "대략 위치"},
    "android.permission.ACCESS_BACKGROUND_LOCATION": {"level": "dangerous", "info": "백그라운드 위치"},
    "android.permission.READ_PHONE_STATE": {"level": "dangerous", "info": "전화 상태 (IMEI 포함)"},
    "android.permission.READ_PHONE_NUMBERS": {"level": "dangerous", "info": "전화번호 조회"},
    "android.permission.CALL_PHONE": {"level": "dangerous", "info": "전화 걸기"},
    "android.permission.READ_CALL_LOG": {"level": "dangerous", "info": "통화 기록 읽기"},
    "android.permission.WRITE_CALL_LOG": {"level": "dangerous", "info": "통화 기록 쓰기"},
    "android.permission.ADD_VOICEMAIL": {"level": "dangerous", "info": "음성메시지 추가"},
    "android.permission.USE_SIP": {"level": "dangerous", "info": "SIP 통화"},
    "android.permission.PROCESS_OUTGOING_CALLS": {"level": "dangerous", "info": "발신 통화 가로채기"},
    "android.permission.BODY_SENSORS": {"level": "dangerous", "info": "신체 센서"},
    "android.permission.SEND_SMS": {"level": "dangerous", "info": "SMS 발송"},
    "android.permission.RECEIVE_SMS": {"level": "dangerous", "info": "SMS 수신"},
    "android.permission.READ_SMS": {"level": "dangerous", "info": "SMS 읽기"},
    "android.permission.RECEIVE_WAP_PUSH": {"level": "dangerous", "info": "WAP 푸시 수신"},
    "android.permission.RECEIVE_MMS": {"level": "dangerous", "info": "MMS 수신"},
    "android.permission.READ_EXTERNAL_STORAGE": {"level": "dangerous", "info": "외부 저장소 읽기"},
    "android.permission.WRITE_EXTERNAL_STORAGE": {"level": "dangerous", "info": "외부 저장소 쓰기"},
    "android.permission.MANAGE_EXTERNAL_STORAGE": {"level": "dangerous", "info": "전체 외부 저장소 관리"},
    "android.permission.READ_MEDIA_IMAGES": {"level": "dangerous", "info": "이미지 미디어 읽기"},
    "android.permission.READ_MEDIA_VIDEO": {"level": "dangerous", "info": "비디오 미디어 읽기"},
    "android.permission.READ_MEDIA_AUDIO": {"level": "dangerous", "info": "오디오 미디어 읽기"},
    "android.permission.POST_NOTIFICATIONS": {"level": "dangerous", "info": "알림 게시 (Android 13+)"},
    "android.permission.BLUETOOTH_CONNECT": {"level": "dangerous", "info": "BT 기기 연결"},
    "android.permission.BLUETOOTH_SCAN": {"level": "dangerous", "info": "BT 스캔"},
    "android.permission.NEARBY_WIFI_DEVICES": {"level": "dangerous", "info": "근처 Wi-Fi 기기"},
    "android.permission.UWB_RANGING": {"level": "dangerous", "info": "UWB 거리 측정"},
    "android.permission.ACCESS_MEDIA_LOCATION": {"level": "dangerous", "info": "미디어 위치 메타데이터"},
    "android.permission.ACTIVITY_RECOGNITION": {"level": "dangerous", "info": "신체활동 인식"},

    # --- normal ---
    "android.permission.INTERNET": {"level": "normal", "info": "인터넷 접근"},
    "android.permission.ACCESS_NETWORK_STATE": {"level": "normal", "info": "네트워크 상태 조회"},
    "android.permission.ACCESS_WIFI_STATE": {"level": "normal", "info": "Wi-Fi 상태 조회"},
    "android.permission.CHANGE_WIFI_STATE": {"level": "normal", "info": "Wi-Fi 상태 변경"},
    "android.permission.WAKE_LOCK": {"level": "normal", "info": "절전 방지"},
    "android.permission.VIBRATE": {"level": "normal", "info": "진동"},
    "android.permission.FOREGROUND_SERVICE": {"level": "normal", "info": "포그라운드 서비스"},
    "android.permission.FOREGROUND_SERVICE_DATA_SYNC": {"level": "normal", "info": "FGS 데이터 동기화"},
    "android.permission.FOREGROUND_SERVICE_LOCATION": {"level": "normal", "info": "FGS 위치"},
    "android.permission.RECEIVE_BOOT_COMPLETED": {"level": "normal", "info": "부팅 완료 수신"},
    "android.permission.BLUETOOTH": {"level": "normal", "info": "BT 기본"},
    "android.permission.BLUETOOTH_ADMIN": {"level": "normal", "info": "BT 관리"},
    "android.permission.NFC": {"level": "normal", "info": "NFC"},
    "android.permission.MODIFY_AUDIO_SETTINGS": {"level": "normal", "info": "오디오 설정 변경"},
    "android.permission.SET_ALARM": {"level": "normal", "info": "알람 설정"},
    "android.permission.SCHEDULE_EXACT_ALARM": {"level": "normal", "info": "정확한 알람"},
    "android.permission.USE_BIOMETRIC": {"level": "normal", "info": "생체 인증"},
    "android.permission.USE_FINGERPRINT": {"level": "normal", "info": "지문 인증 (deprecated)"},
    "android.permission.REQUEST_INSTALL_PACKAGES": {"level": "signature", "info": "앱 설치 요청"},
    "android.permission.REQUEST_DELETE_PACKAGES": {"level": "signature", "info": "앱 삭제 요청"},
    "android.permission.QUERY_ALL_PACKAGES": {"level": "normal", "info": "설치된 모든 패키지 조회"},

    # --- signature / system / privileged ---
    "android.permission.SYSTEM_ALERT_WINDOW": {"level": "signature", "info": "다른 앱 위에 그리기 (오버레이 공격 위험)"},
    "android.permission.WRITE_SETTINGS": {"level": "signature", "info": "시스템 설정 수정"},
    "android.permission.PACKAGE_USAGE_STATS": {"level": "signature", "info": "사용 통계 조회"},
    "android.permission.BIND_ACCESSIBILITY_SERVICE": {"level": "signature", "info": "접근성 서비스 바인드 (악성 자동화 위험)"},
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": {"level": "signature", "info": "알림 리스너"},
    "android.permission.BIND_DEVICE_ADMIN": {"level": "signature", "info": "기기 관리자"},
    "android.permission.BIND_VPN_SERVICE": {"level": "signature", "info": "VPN 서비스"},
    "android.permission.BIND_INPUT_METHOD": {"level": "signature", "info": "입력 메서드"},
    "android.permission.READ_LOGS": {"level": "signature", "info": "시스템 로그 읽기"},
    "android.permission.DUMP": {"level": "signature", "info": "시스템 상태 덤프"},
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS": {"level": "signature", "info": "파일시스템 마운트"},
    "android.permission.INSTALL_PACKAGES": {"level": "signature", "info": "패키지 설치 (시스템)"},
    "android.permission.DELETE_PACKAGES": {"level": "signature", "info": "패키지 삭제 (시스템)"},

    # --- google services / vendor ---
    "com.google.android.c2dm.permission.RECEIVE": {"level": "signature", "info": "GCM/FCM 메시지 수신"},
    "com.google.android.gms.permission.AD_ID": {"level": "normal", "info": "광고 ID 사용"},
    "com.android.vending.BILLING": {"level": "normal", "info": "Google Play 결제"},
}

# Permissions that are commonly abused and should always be flagged as such
ABUSE_RISK = {
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.READ_LOGS",
    "android.permission.PACKAGE_USAGE_STATS",
}


def classify(perms: list[str]) -> list[dict[str, Any]]:
    """Return a list of {name, level, info, abuse_risk} entries."""
    out: list[dict[str, Any]] = []
    for name in perms:
        meta = PERMISSION_DB.get(name)
        if meta:
            out.append({
                "name": name,
                "level": meta["level"],
                "info": meta["info"],
                "abuse_risk": name in ABUSE_RISK,
            })
        else:
            # Unknown / vendor / app-defined custom permission
            level = "custom" if "." in name and not name.startswith("android.permission.") else "unknown"
            out.append({
                "name": name,
                "level": level,
                "info": "",
                "abuse_risk": False,
            })
    # Sort: dangerous first, then signature, normal, custom, unknown
    order = {"dangerous": 0, "signature": 1, "signatureOrSystem": 1,
             "normal": 2, "custom": 3, "unknown": 4}
    out.sort(key=lambda d: (order.get(d["level"], 9), d["name"]))
    return out


def summary(classified: list[dict[str, Any]]) -> dict[str, int]:
    """Count by level for dashboard."""
    s: dict[str, int] = {}
    for d in classified:
        s[d["level"]] = s.get(d["level"], 0) + 1
    return s
