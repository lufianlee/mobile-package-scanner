"""Attack-surface analyzer.

Where the other analyzers each emit a stream of independent findings, this one
answers a single question a pentester actually asks first:

    "What are all the externally-reachable entry points of this app, who can
     reach each one, and how would they be attacked?"

It walks the manifest once and builds a consolidated *attack-surface model*: one
entry point per exported component (activity / activity-alias / service /
receiver / provider), each annotated with

  * the full intent-filter detail (actions, categories, data schemes/hosts/paths)
  * content-provider URI exposure (authorities, grant-uri, path/read/write perms)
  * the *reachability class* — who can actually invoke it:
        any_app            — any installed 3rd-party app, no permission needed
        browser            — any remote web page via a browsable deep link
        same_signature     — only apps signed with the same key
        restricted_unknown — a permission is required but its strength is unknown
  * a concrete attack scenario and the risk factors that drive its exposure

The result feeds a dedicated report section and a headline exposure score, so
the reader sees the app's reachable perimeter in one place instead of
reconstructing it from a dozen scattered findings.
"""
from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

COMPONENT_KINDS = ("activity", "activity-alias", "service", "receiver", "provider")

VIEW_ACTION = "android.intent.action.VIEW"
BROWSABLE = "android.intent.category.BROWSABLE"

# Platform permissions that are signature/privileged strength even though they
# are not declared in the app's own manifest. Any android.permission.BIND_* is
# signature by construction; the rest are the common non-BIND signature perms a
# component might legitimately gate itself with.
KNOWN_SIGNATURE_PERMISSIONS = {
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.INSTALL_PACKAGES",
    "android.permission.DELETE_PACKAGES",
    "android.permission.MANAGE_DEVICE_ADMINS",
    "android.permission.MANAGE_USERS",
    "android.permission.READ_LOGS",
    "android.permission.ACCESS_SURFACE_FLINGER",
    "com.android.launcher.permission.INSTALL_SHORTCUT",
}

# Exposure severity → numeric weight for the headline exposure score.
_EXPOSURE_WEIGHTS = {"critical": 10.0, "high": 6.0, "medium": 3.0,
                     "low": 1.0, "info": 0.3}


# ---------------------------------------------------------------------------
# small XML helpers (mirrors manifest_security so the two agree on parsing)
# ---------------------------------------------------------------------------

def _attr(elem, name: str) -> str | None:
    if elem is None:
        return None
    return elem.get(f"{ANDROID_NS}{name}")


def _resolve(resolver, value):
    if resolver is None or value is None:
        return value
    try:
        return resolver.resolve(value)
    except Exception:  # pragma: no cover - resolver is best-effort
        return value


def _normalize_protection(level: str | None) -> str:
    """Map a raw protectionLevel string to one of signature/dangerous/normal."""
    lv = (level or "normal").lower()
    if "signature" in lv or "system" in lv or "internal" in lv or "privileged" in lv:
        return "signature"
    if "dangerous" in lv:
        return "dangerous"
    return "normal"


def _permission_protection(perm: str | None,
                           custom: dict[str, str]) -> str | None:
    """Return the effective strength of a component's android:permission.

    None when no permission is set; otherwise 'signature' (strong),
    'dangerous'/'normal' (any app can hold it), or 'unknown' when the referenced
    permission is neither declared here nor a recognised platform permission.
    """
    if not perm:
        return None
    if perm in custom:
        return custom[perm]
    if perm.startswith("android.permission.BIND_"):
        return "signature"
    if perm in KNOWN_SIGNATURE_PERMISSIONS:
        return "signature"
    return "unknown"


# ---------------------------------------------------------------------------
# intent-filter / provider extraction
# ---------------------------------------------------------------------------

def _parse_intent_filters(elem, resolver) -> tuple[list[dict], dict | None]:
    """Return (intent_filters, deep_link).

    deep_link is populated (schemes/hosts/auto_verify) when any filter is a
    browsable VIEW filter — i.e. the component is reachable from a web browser.
    """
    filters: list[dict] = []
    dl_schemes: list[str] = []
    dl_hosts: list[str] = []
    dl_auto_verify = False
    is_browsable = False

    for filt in elem.findall("intent-filter"):
        actions = [a.get(f"{ANDROID_NS}name") for a in filt.findall("action")
                   if a.get(f"{ANDROID_NS}name")]
        categories = [c.get(f"{ANDROID_NS}name") for c in filt.findall("category")
                      if c.get(f"{ANDROID_NS}name")]
        data = []
        for d in filt.findall("data"):
            entry = {
                "scheme": _resolve(resolver, d.get(f"{ANDROID_NS}scheme")),
                "host": _resolve(resolver, d.get(f"{ANDROID_NS}host")),
                "port": d.get(f"{ANDROID_NS}port"),
                "path": _resolve(resolver, d.get(f"{ANDROID_NS}path")),
                "pathPrefix": _resolve(resolver, d.get(f"{ANDROID_NS}pathPrefix")),
                "pathPattern": _resolve(resolver, d.get(f"{ANDROID_NS}pathPattern")),
                "mimeType": d.get(f"{ANDROID_NS}mimeType"),
            }
            data.append({k: v for k, v in entry.items() if v})
        auto_verify = filt.get(f"{ANDROID_NS}autoVerify") == "true"
        filters.append({
            "actions": actions,
            "categories": categories,
            "data": data,
            "auto_verify": auto_verify,
        })

        if VIEW_ACTION in actions and BROWSABLE in categories:
            is_browsable = True
            dl_auto_verify = dl_auto_verify or auto_verify
            for d in data:
                if d.get("scheme"):
                    dl_schemes.append(d["scheme"])
                if d.get("host"):
                    dl_hosts.append(d["host"])

    deep_link = None
    if is_browsable:
        deep_link = {
            "schemes": sorted(set(dl_schemes)),
            "hosts": sorted(set(dl_hosts)),
            "auto_verify": dl_auto_verify,
        }
    return filters, deep_link


def _grant_is_overbroad(elem) -> bool:
    for g in elem.findall("grant-uri-permission"):
        pattern = _attr(g, "pathPattern")
        path = _attr(g, "path")
        prefix = _attr(g, "pathPrefix")
        if pattern in ("*", ".*") or (pattern and pattern.startswith(".*")):
            return True
        if path == "/" or prefix in ("", "/"):
            return True
    return False


def _parse_provider(elem, resolver) -> dict:
    path_perms = []
    for pp in elem.findall("path-permission"):
        path_perms.append({
            "path": _attr(pp, "path"),
            "pathPrefix": _attr(pp, "pathPrefix"),
            "pathPattern": _attr(pp, "pathPattern"),
            "read_permission": _attr(pp, "readPermission"),
            "write_permission": _attr(pp, "writePermission"),
        })
    return {
        "authorities": _resolve(resolver, _attr(elem, "authorities")) or "",
        "grant_uri_permissions": _attr(elem, "grantUriPermissions") == "true"
                                 or elem.find("grant-uri-permission") is not None,
        "grant_overbroad": _grant_is_overbroad(elem),
        "read_permission": _attr(elem, "readPermission"),
        "write_permission": _attr(elem, "writePermission"),
        "path_permissions": path_perms,
    }


# ---------------------------------------------------------------------------
# classification
# ---------------------------------------------------------------------------

def _reachability(protection: str | None, browsable: bool) -> str:
    strong = protection == "signature"
    if browsable and not strong:
        return "browser"
    if protection is None:
        return "any_app"
    if strong:
        return "same_signature"
    if protection == "unknown":
        return "restricted_unknown"
    return "any_app"  # normal / dangerous — any app can hold the permission


_ATTACKER = {
    "any_app": "Any installed 3rd-party app (no permission required)",
    "browser": "Any remote web page / link the victim opens in a browser",
    "same_signature": "Only apps signed with the same certificate",
    "restricted_unknown": "Any app that can obtain the required permission",
}


def _exposure_and_risks(kind: str, reachability: str, provider: dict | None,
                        deep_link: dict | None,
                        protection: str | None) -> tuple[str, list[str]]:
    risks: list[str] = []

    if reachability == "same_signature":
        return "low", risks
    if protection in ("normal", "dangerous"):
        risks.append(
            f"android:permission uses protectionLevel={protection} — any app "
            "can hold it, so it provides no real protection")

    if kind == "provider":
        if reachability == "restricted_unknown":
            base = "medium"
        else:  # any_app / browser
            base = "high"
            risks.append("Exported content provider reachable without a "
                         "signature-level permission — content:// URIs are open")
        if provider and provider.get("grant_overbroad"):
            risks.append("grant-uri-permission exposes broad URI paths "
                         "(pathPattern=.* / root) — callers get temporary R/W")
            base = "critical"
        return base, risks

    if kind in ("service", "receiver"):
        if reachability == "restricted_unknown":
            return "medium", risks
        risks.append(f"Exported {kind} accepts external "
                     f"{'intents/binds' if kind == 'service' else 'broadcasts'} "
                     "with no signature-level protection")
        return "high", risks

    # activity / activity-alias
    if reachability == "browser":
        https_no_verify = bool(
            deep_link and not deep_link["auto_verify"]
            and "https" in deep_link["schemes"] and deep_link["hosts"])
        if https_no_verify:
            risks.append("HTTPS deep link without android:autoVerify — a "
                         "malicious app can register the same host and hijack "
                         "the link")
            return "high", risks
        return "medium", risks
    if reachability == "restricted_unknown":
        return "low", risks
    return "medium", risks  # any_app


_SCENARIO = {
    "activity": ("A malicious app crafts an Intent (or a web page crafts a "
                 "deep link) targeting this activity to smuggle attacker-"
                 "controlled extras/URIs into a privileged screen "
                 "(intent redirection, UI/task hijack, parameter injection)."),
    "activity-alias": ("A malicious app targets this alias to reach the "
                       "underlying activity with attacker-controlled extras."),
    "service": ("A malicious app binds to or starts this service and drives "
                "its exported operations (IPC command injection, privileged "
                "action on behalf of the attacker)."),
    "receiver": ("A malicious app broadcasts a forged Intent to this receiver "
                 "to trigger its handler with spoofed data (broadcast "
                 "injection, state manipulation)."),
    "provider": ("A malicious app queries/updates content:// URIs on this "
                 "provider to read or tamper with app data, or abuses "
                 "grant-uri-permission to reach files it should not (SQLi, "
                 "path traversal, data exfiltration)."),
}


def _build_entry(kind: str, elem, package: str, custom: dict[str, str],
                 resolver) -> dict | None:
    name = _attr(elem, "name") or "<unnamed>"
    exported_attr = _attr(elem, "exported")
    has_filter = elem.find("intent-filter") is not None
    if exported_attr is not None:
        exported = exported_attr.lower() == "true"
        export_reason = "explicit"
    else:
        exported = has_filter
        export_reason = "implicit_intent_filter"
    if not exported:
        return None

    permission = _attr(elem, "permission")
    protection = _permission_protection(permission, custom)
    intent_filters, deep_link = _parse_intent_filters(elem, resolver)
    browsable = deep_link is not None
    reachability = _reachability(protection, browsable)

    provider = _parse_provider(elem, resolver) if kind == "provider" else None
    # For a provider, read/write permissions can gate access even if the
    # component-level permission is absent.
    if provider and reachability == "any_app":
        rp = _permission_protection(provider["read_permission"], custom)
        wp = _permission_protection(provider["write_permission"], custom)
        if rp == "signature" and wp == "signature":
            reachability = "same_signature"
        elif rp == "unknown" or wp == "unknown":
            reachability = "restricted_unknown"

    exposure, risks = _exposure_and_risks(
        kind, reachability, provider, deep_link, protection)

    return {
        "type": kind,
        "name": name,
        "exported": True,
        "export_reason": export_reason,
        "permission": permission,
        "permission_protection": protection,
        "reachability": reachability,
        "attacker": _ATTACKER.get(reachability, "Unknown"),
        "browser_reachable": browsable,
        "deep_link": deep_link,
        "intent_filters": intent_filters,
        "provider": provider,
        "exposure": exposure,
        "risk_factors": risks,
        "attack_scenario": _SCENARIO.get(kind, ""),
    }


_EXPOSURE_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _entry_sort_key(ep: dict) -> tuple[int, str, str]:
    """Most-exposed first, then stable by type + name."""
    return (_EXPOSURE_RANK.get(ep["exposure"], 5), ep["type"], ep["name"])


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def analyze(xml_root, package: str = "", resolver=None) -> dict[str, Any]:
    """Build the attack-surface model for an Android manifest."""
    empty = {
        "entry_points": [],
        "custom_permissions": [],
        "app_flags": {},
        "summary": _summary([], 0),
    }
    if xml_root is None:
        return empty

    # Custom permission inventory first so component gates can be resolved.
    custom: dict[str, str] = {}
    custom_permissions: list[dict] = []
    for perm in xml_root.iter("permission"):
        pname = _attr(perm, "name")
        if not pname:
            continue
        raw = _attr(perm, "protectionLevel")
        norm = _normalize_protection(raw)
        custom[pname] = norm
        custom_permissions.append({
            "name": pname,
            "protection_level": raw or "normal",
            "protection": norm,
            "weak": norm != "signature",
        })

    total_components = 0
    entry_points: list[dict] = []
    for kind in COMPONENT_KINDS:
        for elem in xml_root.iter(kind):
            total_components += 1
            entry = _build_entry(kind, elem, package, custom, resolver)
            if entry is not None:
                entry_points.append(entry)

    entry_points.sort(key=_entry_sort_key)

    app_elem = xml_root.find(".//application")
    if app_elem is not None:
        allow_backup = _attr(app_elem, "allowBackup")
        nsc = _attr(app_elem, "networkSecurityConfig")
        app_flags = {
            "debuggable": _attr(app_elem, "debuggable") == "true",
            "allow_backup": allow_backup is None or allow_backup.lower() == "true",
            "uses_cleartext_traffic": _attr(app_elem, "usesCleartextTraffic") == "true",
            "network_security_config": bool(nsc),
        }
    else:
        app_flags = {}

    return {
        "entry_points": entry_points,
        "custom_permissions": custom_permissions,
        "app_flags": app_flags,
        "summary": _summary(entry_points, total_components),
    }


def analyze_ios(url_schemes: list[str], bundle_id: str = "") -> dict[str, Any]:
    """Attack surface for an iOS app (custom URL schemes are the primary
    externally-reachable entry points)."""
    entry_points: list[dict] = []
    for scheme in url_schemes:
        entry_points.append({
            "type": "url_scheme",
            "name": scheme,
            "exported": True,
            "export_reason": "url_scheme",
            "permission": None,
            "permission_protection": None,
            "reachability": "browser",
            "attacker": "Any app or web page that opens a "
                        f"{scheme}:// URL",
            "browser_reachable": True,
            "deep_link": {"schemes": [scheme], "hosts": [], "auto_verify": False},
            "intent_filters": [],
            "provider": None,
            "exposure": "medium",
            "risk_factors": [
                f"Custom URL scheme {scheme}:// can be invoked by any other app "
                "or web page; validate all incoming parameters and never trust "
                "the caller's identity (any app can claim the same scheme)."
            ],
            "attack_scenario": (
                f"A malicious app or web page opens {scheme}://… with crafted "
                "parameters to trigger unintended in-app actions "
                "(deep-link/URL-scheme hijacking, parameter injection)."),
        })
    return {
        "entry_points": entry_points,
        "custom_permissions": [],
        "app_flags": {},
        "summary": _summary(entry_points, len(entry_points)),
    }


def _summary(entry_points: list[dict], total_components: int) -> dict[str, Any]:
    exposure_counts = {k: 0 for k in _EXPOSURE_WEIGHTS}
    by_type: dict[str, int] = {}
    by_reachability: dict[str, int] = {}
    weight = 0.0
    unprotected = 0
    browsable = 0
    providers = 0

    for ep in entry_points:
        exposure_counts[ep["exposure"]] = exposure_counts.get(ep["exposure"], 0) + 1
        weight += _EXPOSURE_WEIGHTS.get(ep["exposure"], 0.3)
        by_type[ep["type"]] = by_type.get(ep["type"], 0) + 1
        by_reachability[ep["reachability"]] = \
            by_reachability.get(ep["reachability"], 0) + 1
        if ep["permission_protection"] != "signature":
            unprotected += 1
        if ep.get("browser_reachable"):
            browsable += 1
        if ep["type"] == "provider":
            providers += 1

    return {
        "total_components": total_components,
        "exported_components": len(entry_points),
        "unprotected_exported": unprotected,
        "browsable_deeplinks": browsable,
        "exported_providers": providers,
        "by_type": by_type,
        "by_reachability": by_reachability,
        "exposure_counts": exposure_counts,
        "exposure_weight": round(weight, 1),
        "exposure_score": min(100, round(weight)),
    }
