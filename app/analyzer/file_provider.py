"""Android FileProvider / meta-data 'android.support.FILE_PROVIDER_PATHS' inspection.

Any `<provider>` that exposes a FILE_PROVIDER_PATHS resource gets the referenced
XML resolved and its paths listed. Overly broad paths (`<root-path path="/">`
etc.) produce high-severity findings — this is the classic CWE-926 /
"FileProvider path traversal" mis-configuration.
"""
from __future__ import annotations

import logging
from typing import Any
from xml.etree import ElementTree as ET

log = logging.getLogger(__name__)

NS = "{http://schemas.android.com/apk/res/android}"

PATH_TAGS = (
    "root-path", "files-path", "cache-path", "external-path",
    "external-files-path", "external-cache-path", "external-media-path",
)

BROAD_PATTERNS = ("", "/", ".", "./", "*")


def _new(severity: str, rule: str, title: str, description: str,
         remediation: str = "", evidence: list[str] | None = None) -> dict[str, Any]:
    return {
        "rule": rule, "severity": severity, "title": title,
        "description": description, "cwe": "CWE-926",
        "remediation": remediation, "evidence": evidence or [],
    }


def analyze(xml_root, resolver) -> dict[str, Any]:
    """Return {"findings": [...], "providers": [{"name": ..., "paths": [...]}]}."""
    out: dict[str, Any] = {"findings": [], "providers": []}
    if xml_root is None:
        return out

    for provider in xml_root.iter("provider"):
        md_ref = None
        for md in provider.findall("meta-data"):
            mname = md.get(f"{NS}name")
            if mname in (
                "android.support.FILE_PROVIDER_PATHS",
                "androidx.core.content.FileProvider",
            ):
                md_ref = md.get(f"{NS}resource") or md.get(f"{NS}value")
                break
        if not md_ref:
            continue

        entry: dict[str, Any] = {
            "name": provider.get(f"{NS}name"),
            "authorities": provider.get(f"{NS}authorities"),
            "exported": provider.get(f"{NS}exported") == "true",
            "resource_ref": md_ref,
            "resource_path": None,
            "paths": [],
        }

        if resolver is not None:
            xml_path = resolver.resolve_xml_path(md_ref)
            entry["resource_path"] = xml_path
            if xml_path:
                xml_text = resolver.read_axml_text(xml_path)
                if xml_text:
                    _parse_paths_xml(xml_text, entry, out)

        out["providers"].append(entry)

    return out


def _parse_paths_xml(xml_text: str, entry: dict[str, Any],
                     out: dict[str, Any]) -> None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        out["findings"].append(_new(
            "info", "file_provider_parse_failed",
            f"FileProvider paths XML 파싱 실패: {entry.get('name')}",
            f"{e}",
        ))
        return

    for child in root:
        tag = (child.tag or "").rsplit("}", 1)[-1]
        if tag not in PATH_TAGS:
            continue
        path_attr = child.get("path", "")
        name_attr = child.get("name", "")
        entry["paths"].append({
            "tag": tag, "path": path_attr, "name": name_attr,
        })

        if path_attr in BROAD_PATTERNS:
            sev = "critical" if tag == "root-path" else "high"
            out["findings"].append(_new(
                sev, "file_provider_broad_path",
                f"{tag} path='{path_attr}' in {entry.get('name')}",
                f"FileProvider가 {tag}의 전체 루트(path='{path_attr}')를 "
                "공유 가능하게 노출합니다. 이 provider authority로 Intent를 "
                "보내는 다른 앱이 임의 파일에 접근할 수 있습니다.",
                remediation="path 속성을 구체적 서브디렉터리로 제한하거나, "
                            "공유 대상 디렉터리만 노출하세요.",
                evidence=[
                    f"authority={entry.get('authorities')}",
                    f"<{tag} path='{path_attr}'/>",
                ],
            ))
