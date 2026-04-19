"""Lightweight tracker / SDK detection.

Built-in starter database of common ad / analytics / attribution / crash SDKs.
Match strategy: substring/prefix scan over a) DEX printable strings (which
contain class names) and b) extracted file paths. Hits are aggregated and
deduped per-tracker.

This is intentionally a small, opinionated list — not a full Exodus dump.
Extend `TRACKERS` as needed.
"""
from __future__ import annotations

from typing import Iterable

# Each entry: {id, name, category, signatures (list of substrings to match)}
TRACKERS: list[dict] = [
    {"id": "google_admob", "name": "Google AdMob", "category": "advertising",
     "signatures": ["com.google.android.gms.ads", "com/google/android/gms/ads"]},
    {"id": "google_analytics", "name": "Google Analytics", "category": "analytics",
     "signatures": ["com.google.android.gms.analytics", "com.google.firebase.analytics"]},
    {"id": "google_firebase", "name": "Google Firebase", "category": "platform",
     "signatures": ["com.google.firebase", "firebase-perf", "firebase_crashlytics"]},
    {"id": "google_crashlytics", "name": "Google Crashlytics", "category": "crash",
     "signatures": ["com.google.firebase.crashlytics", "io.fabric.sdk"]},
    {"id": "facebook_sdk", "name": "Meta / Facebook SDK", "category": "social_advertising",
     "signatures": ["com.facebook.appevents", "com.facebook.ads", "com.facebook.login"]},
    {"id": "appsflyer", "name": "AppsFlyer", "category": "attribution",
     "signatures": ["com.appsflyer", "com/appsflyer"]},
    {"id": "adjust", "name": "Adjust", "category": "attribution",
     "signatures": ["com.adjust.sdk", "com/adjust/sdk"]},
    {"id": "branch", "name": "Branch.io", "category": "attribution",
     "signatures": ["io.branch.referral", "io/branch/referral"]},
    {"id": "kochava", "name": "Kochava", "category": "attribution",
     "signatures": ["com.kochava"]},
    {"id": "amplitude", "name": "Amplitude", "category": "analytics",
     "signatures": ["com.amplitude.api", "com/amplitude"]},
    {"id": "mixpanel", "name": "Mixpanel", "category": "analytics",
     "signatures": ["com.mixpanel.android"]},
    {"id": "segment", "name": "Segment", "category": "analytics",
     "signatures": ["com.segment.analytics"]},
    {"id": "flurry", "name": "Flurry", "category": "analytics",
     "signatures": ["com.flurry.android"]},
    {"id": "yandex_metrica", "name": "Yandex AppMetrica", "category": "analytics",
     "signatures": ["com.yandex.metrica"]},
    {"id": "sentry", "name": "Sentry", "category": "crash",
     "signatures": ["io.sentry"]},
    {"id": "bugsnag", "name": "Bugsnag", "category": "crash",
     "signatures": ["com.bugsnag.android"]},
    {"id": "newrelic", "name": "New Relic Mobile", "category": "performance",
     "signatures": ["com.newrelic.agent.android"]},
    {"id": "datadog", "name": "Datadog RUM", "category": "performance",
     "signatures": ["com.datadog.android"]},
    {"id": "onesignal", "name": "OneSignal", "category": "push",
     "signatures": ["com.onesignal"]},
    {"id": "airship", "name": "Airship", "category": "push",
     "signatures": ["com.urbanairship"]},
    {"id": "pendo", "name": "Pendo", "category": "analytics",
     "signatures": ["sdk.pendo.io"]},
    {"id": "hotjar", "name": "Hotjar", "category": "analytics",
     "signatures": ["com.hotjar"]},
    {"id": "smartlook", "name": "Smartlook", "category": "session_replay",
     "signatures": ["com.smartlook.android"]},
    {"id": "fullstory", "name": "FullStory", "category": "session_replay",
     "signatures": ["com.fullstory"]},
    {"id": "uxcam", "name": "UXCam", "category": "session_replay",
     "signatures": ["com.uxcam"]},
    {"id": "tealium", "name": "Tealium", "category": "tag_manager",
     "signatures": ["com.tealium"]},
    {"id": "kakao_sdk", "name": "Kakao SDK", "category": "social",
     "signatures": ["com.kakao.sdk", "com/kakao/sdk"]},
    {"id": "naver_login", "name": "Naver Login", "category": "social",
     "signatures": ["com.navercorp.nid", "com.nhn.android.naverlogin"]},
    {"id": "line_sdk", "name": "LINE SDK", "category": "social",
     "signatures": ["com.linecorp.linesdk"]},
    {"id": "wechat_sdk", "name": "WeChat SDK", "category": "social",
     "signatures": ["com.tencent.mm.opensdk"]},
    {"id": "tiktok_sdk", "name": "TikTok SDK", "category": "social",
     "signatures": ["com.bytedance.sdk"]},
    {"id": "moengage", "name": "MoEngage", "category": "engagement",
     "signatures": ["com.moengage"]},
    {"id": "braze", "name": "Braze", "category": "engagement",
     "signatures": ["com.appboy", "com.braze"]},
    {"id": "iterable", "name": "Iterable", "category": "engagement",
     "signatures": ["com.iterable.iterableapi"]},
    {"id": "pangle", "name": "Pangle (TikTok Ads)", "category": "advertising",
     "signatures": ["com.bytedance.sdk.openadsdk"]},
    {"id": "applovin", "name": "AppLovin", "category": "advertising",
     "signatures": ["com.applovin"]},
    {"id": "ironsource", "name": "ironSource", "category": "advertising",
     "signatures": ["com.ironsource"]},
    {"id": "unity_ads", "name": "Unity Ads", "category": "advertising",
     "signatures": ["com.unity3d.ads"]},
    {"id": "vungle", "name": "Vungle", "category": "advertising",
     "signatures": ["com.vungle"]},
]


def detect(corpus: Iterable[str]) -> list[dict]:
    """Scan a stream of strings (DEX strings, file paths, etc.) for tracker hits.

    Returns a list of {id, name, category, signature_hits, sample_match}.
    """
    text_blob = "\n".join(s for s in corpus if s)
    out: list[dict] = []
    for tracker in TRACKERS:
        hits: list[str] = []
        for sig in tracker["signatures"]:
            if sig in text_blob:
                hits.append(sig)
        if hits:
            out.append({
                "id": tracker["id"],
                "name": tracker["name"],
                "category": tracker["category"],
                "signatures_matched": hits,
            })
    return out
