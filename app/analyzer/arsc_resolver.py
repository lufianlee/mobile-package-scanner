"""Resolve Android resource references (`@0x7F120110`, `@7F12010F`, decimal IDs)
to their actual string values and binary-AXML payloads.

Many security-relevant manifest attributes store their values as resource
references rather than literal strings — e.g. `com.kakao.sdk.AppKey="@7F12010F"`,
`<data android:scheme="@7F120110">`, `android:dataExtractionRules="@7F150002"`.
Without resolution, the analyzer treats them as opaque IDs and misses hardcoded
keys, real deep-link schemes, and referenced XML policies.
"""
from __future__ import annotations

import logging
import re
from typing import Any

log = logging.getLogger(__name__)

_HEX_REF = re.compile(r"^@([0-9A-Fa-f]{8})$")
_HEX_REF_0X = re.compile(r"^@0x([0-9A-Fa-f]+)$")
_DECIMAL_REF = re.compile(r"^@(\d+)$")


def _parse_ref(value: Any) -> int | None:
    if not isinstance(value, str) or not value.startswith("@"):
        return None
    # Skip framework-namespaced refs like @android:xxx — we can't resolve those.
    if ":" in value:
        return None
    m = _HEX_REF_0X.match(value)
    if m:
        try:
            return int(m.group(1), 16)
        except ValueError:
            return None
    m = _HEX_REF.match(value)
    if m:
        try:
            return int(m.group(1), 16)
        except ValueError:
            return None
    m = _DECIMAL_REF.match(value)
    if m:
        try:
            return int(m.group(1))
        except ValueError:
            return None
    return None


class ArscResolver:
    """Resolve @hex/@0xhex/@decimal resource references against an APK's ARSC.

    Usage:
        r = ArscResolver(apk)
        r.resolve("@7F12010F")            # → "ec08219cfb51a40755f3b7e7f4e700d7"
        r.resolve_xml_path("@7F150002")   # → "res/xml/data_extraction_rules.xml"
        r.read_axml_text("res/xml/...")   # → decoded XML as str

    All methods are safe (return None / original on any failure).
    """

    def __init__(self, apk: Any) -> None:
        self._apk = apk
        try:
            self._arsc = apk.get_android_resources()
        except Exception as e:  # androguard raises various types
            log.debug("arsc_resolver: no ARSC available: %s", e)
            self._arsc = None
        self._str_cache: dict[str, str] = {}
        self._xml_path_cache: dict[str, str] = {}

    @property
    def available(self) -> bool:
        return self._arsc is not None

    def resolve(self, value: Any) -> Any:
        """If value is an `@ref` and resolvable to a string, return the string;
        otherwise return the input unchanged.
        """
        if not isinstance(value, str):
            return value
        if value in self._str_cache:
            return self._str_cache[value]
        rid = _parse_ref(value)
        if rid is None or self._arsc is None:
            return value
        resolved = self._resolve_rid_to_string(rid)
        if resolved is None:
            return value
        self._str_cache[value] = resolved
        return resolved

    def resolve_all(self, values: list[Any]) -> list[Any]:
        return [self.resolve(v) for v in values]

    def resolve_xml_path(self, value: Any) -> str | None:
        """Resolve `@ref` pointing at an XML resource to its zip path.

        Returns e.g. 'res/xml/data_extraction_rules.xml' or None.
        """
        if not isinstance(value, str):
            return None
        if value in self._xml_path_cache:
            return self._xml_path_cache[value]
        rid = _parse_ref(value)
        if rid is None or self._arsc is None:
            return None
        try:
            entries = self._arsc.get_res_configs(rid)
        except Exception as e:
            log.debug("arsc get_res_configs(%#x) failed: %s", rid, e)
            return None
        for _config, ate in entries or []:
            v = _ate_value(ate)
            if isinstance(v, str) and v.startswith("res/") and v.endswith(".xml"):
                self._xml_path_cache[value] = v
                return v
        return None

    def read_axml_text(self, zip_path: str) -> str | None:
        """Read a binary AXML resource from the APK and return it as text XML."""
        try:
            data = self._apk.get_file(zip_path)
        except Exception as e:
            log.debug("get_file(%s) failed: %s", zip_path, e)
            return None
        if not data:
            return None
        # If the file is already plain text XML (rare for compiled APKs), return as-is.
        if data.lstrip().startswith(b"<?xml") or data.lstrip().startswith(b"<"):
            try:
                return data.decode("utf-8", errors="replace")
            except UnicodeDecodeError:
                pass
        try:
            from androguard.core.axml import AXMLPrinter
            printer = AXMLPrinter(data)
            buf = printer.get_buff()
            if not buf:
                return None
            if isinstance(buf, bytes):
                return buf.decode("utf-8", errors="replace")
            return str(buf)
        except Exception as e:
            log.debug("AXMLPrinter failed for %s: %s", zip_path, e)
            return None

    # ---------------- internals ----------------

    def _resolve_rid_to_string(self, rid: int) -> str | None:
        try:
            entries = self._arsc.get_res_configs(rid)
        except Exception as e:
            log.debug("arsc get_res_configs(%#x) failed: %s", rid, e)
            return None
        default_vals: list[str] = []
        other_vals: list[str] = []
        for config, ate in entries or []:
            v = _ate_value(ate)
            if not isinstance(v, str) or not v:
                continue
            # Skip values that are themselves paths to XML/binary resources
            # — those aren't string resources, they're file refs.
            if v.startswith("res/") and v.endswith((".xml", ".png", ".jpg", ".webp")):
                continue
            try:
                lang = config.get_language() if hasattr(config, "get_language") else None
            except Exception:
                lang = None
            # default locale (unspecified) preferred
            if not lang or lang in ("\x00\x00", ""):
                default_vals.append(v)
            else:
                other_vals.append(v)
        if default_vals:
            return default_vals[0]
        if other_vals:
            return other_vals[0]
        return None


def _ate_value(ate: Any) -> Any:
    """Extract a string-or-path value from an ARSCResTableEntry regardless of
    exact androguard version."""
    if ate is None:
        return None
    for attr in ("get_key_data", "get_value", "get_data"):
        fn = getattr(ate, attr, None)
        if callable(fn):
            try:
                v = fn()
            except Exception:
                continue
            if v is not None:
                return v
    # Fallback: __str__
    try:
        return str(ate)
    except Exception:
        return None
