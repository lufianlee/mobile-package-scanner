"""Permission ↔ API call mapping.

For each declared dangerous permission, look for API smali / class signatures
that typically require that permission. Reports `{permission: [matched_apis]}`.
This helps the analyst spot:
  (a) declared but unused permissions (over-privileging)
  (b) used-but-not-declared APIs (will SecurityException at runtime).
"""
from __future__ import annotations

from typing import Any, Iterable

# Permission → list of substring patterns to look for in DEX strings.
# Keep short; expand as needed.
PERM_TO_API: dict[str, list[str]] = {
    "android.permission.READ_CONTACTS": [
        "Landroid/provider/ContactsContract", "ContactsContract.Contacts"
    ],
    "android.permission.READ_CALENDAR": [
        "Landroid/provider/CalendarContract"
    ],
    "android.permission.CAMERA": [
        "Landroid/hardware/Camera", "Landroidx/camera/", "android.hardware.camera2"
    ],
    "android.permission.RECORD_AUDIO": [
        "Landroid/media/AudioRecord", "Landroid/media/MediaRecorder"
    ],
    "android.permission.ACCESS_FINE_LOCATION": [
        "Landroid/location/LocationManager", "FusedLocationProviderClient"
    ],
    "android.permission.ACCESS_COARSE_LOCATION": [
        "Landroid/location/LocationManager", "FusedLocationProviderClient"
    ],
    "android.permission.READ_PHONE_STATE": [
        "Landroid/telephony/TelephonyManager", "getDeviceId", "getSubscriberId",
        "getSimSerialNumber", "getLine1Number"
    ],
    "android.permission.CALL_PHONE": [
        "Landroid/telephony/SmsManager", "Intent.ACTION_CALL"
    ],
    "android.permission.READ_SMS": [
        "Landroid/provider/Telephony$Sms", "content://sms"
    ],
    "android.permission.SEND_SMS": [
        "Landroid/telephony/SmsManager", "sendTextMessage", "sendMultipartTextMessage"
    ],
    "android.permission.RECEIVE_SMS": [
        "android.provider.Telephony.SMS_RECEIVED"
    ],
    "android.permission.READ_EXTERNAL_STORAGE": [
        "getExternalStorage", "MediaStore.Images", "MediaStore.Video"
    ],
    "android.permission.WRITE_EXTERNAL_STORAGE": [
        "getExternalStorageDirectory", "MediaStore.Images.Media.insertImage"
    ],
    "android.permission.MANAGE_EXTERNAL_STORAGE": [
        "Environment.isExternalStorageManager"
    ],
    "android.permission.READ_MEDIA_IMAGES": ["MediaStore.Images"],
    "android.permission.READ_MEDIA_VIDEO": ["MediaStore.Video"],
    "android.permission.READ_MEDIA_AUDIO": ["MediaStore.Audio"],
    "android.permission.GET_ACCOUNTS": [
        "Landroid/accounts/AccountManager"
    ],
    "android.permission.SYSTEM_ALERT_WINDOW": [
        "WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY",
        "TYPE_SYSTEM_ALERT", "Settings.canDrawOverlays"
    ],
    "android.permission.BIND_ACCESSIBILITY_SERVICE": [
        "Landroid/accessibilityservice/AccessibilityService",
        "AccessibilityNodeInfo"
    ],
    "android.permission.PACKAGE_USAGE_STATS": [
        "Landroid/app/usage/UsageStatsManager"
    ],
    "android.permission.QUERY_ALL_PACKAGES": [
        "PackageManager.getInstalledPackages",
        "PackageManager.getInstalledApplications"
    ],
    "android.permission.REQUEST_INSTALL_PACKAGES": [
        "Intent.ACTION_INSTALL_PACKAGE", "PackageInstaller"
    ],
    "android.permission.BLUETOOTH_CONNECT": ["Landroid/bluetooth/"],
    "android.permission.NFC": ["Landroid/nfc/"],
    "android.permission.POST_NOTIFICATIONS": ["NotificationManager.notify"],
    "android.permission.USE_BIOMETRIC": [
        "Landroidx/biometric/", "BiometricPrompt"
    ],
}


def map(declared_perms: Iterable[str], dex_strings: Iterable[str]) -> dict[str, Any]:
    """Cross-reference declared permissions with DEX-string API signatures."""
    blob = "\n".join(s for s in dex_strings if s)
    declared = list(declared_perms)
    used: dict[str, list[str]] = {}
    for perm in declared:
        sigs = PERM_TO_API.get(perm)
        if not sigs:
            continue
        hits = [s for s in sigs if s in blob]
        if hits:
            used[perm] = hits

    # Also detect APIs used WITHOUT a corresponding permission declaration
    declared_set = set(declared)
    used_without = []
    for perm, sigs in PERM_TO_API.items():
        if perm in declared_set:
            continue
        hits = [s for s in sigs if s in blob]
        if hits:
            used_without.append({"permission": perm, "evidence": hits})

    declared_unused = [
        p for p in declared
        if p in PERM_TO_API and p not in used
    ]

    return {
        "declared_count": len(declared),
        "mapped_used": used,                 # declared & used in code
        "declared_unused": declared_unused,  # declared but no API hit (over-privileged)
        "used_undeclared": used_without,     # API hit but not declared (runtime risk)
    }
