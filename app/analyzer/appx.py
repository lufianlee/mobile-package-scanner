"""Windows AppX / MSIX static analysis (basic).

Parses AppxManifest.xml: identity (name, publisher, version), capabilities,
target architectures, dependencies, application entry points. Emits findings
for risky capabilities (broadFileSystemAccess, runFullTrust, etc.).
"""
from __future__ import annotations

import logging
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

log = logging.getLogger(__name__)

# AppX namespaces
APPX_NS = {
    "ax": "http://schemas.microsoft.com/appx/manifest/foundation/windows10",
    "uap": "http://schemas.microsoft.com/appx/manifest/uap/windows10",
    "rescap": "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities",
}

RISKY_CAPS = {
    "broadFileSystemAccess": "사용자 전체 파일시스템 접근 — 광범위한 데이터 노출",
    "runFullTrust": "Win32 권한으로 임의 코드 실행 가능",
    "allowElevation": "관리자 권한 상승 가능",
    "documentsLibrary": "문서 라이브러리 전체 접근",
    "removableStorage": "이동식 저장소 접근",
    "internetClientServer": "양방향 인터넷 통신",
    "privateNetworkClientServer": "사설망 양방향 통신",
}


@dataclass
class AppXApp:
    package_name: str = ""
    publisher: str = ""
    version: str = ""
    architectures: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    applications: list[dict] = field(default_factory=list)
    dependencies: list[dict] = field(default_factory=list)


def _safe_target(extract_dir: Path, member_name: str) -> Path | None:
    member = Path(member_name)
    if member.is_absolute():
        return None
    base = extract_dir.resolve()
    full = (base / member).resolve()
    try:
        full.relative_to(base)
    except ValueError:
        return None
    return full


def parse_appx(appx_path: Path, extract_dir: Path) -> tuple[AppXApp, list[dict[str, Any]]]:
    extract_dir.mkdir(parents=True, exist_ok=True)
    try:
        zf = zipfile.ZipFile(appx_path)
    except zipfile.BadZipFile as e:
        raise RuntimeError(f"Invalid AppX/MSIX archive: {e}") from e

    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = _safe_target(extract_dir, info.filename)
            if target is None:
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, target.open("wb") as out:
                    out.write(src.read())
            except (zipfile.BadZipFile, OSError):
                continue

    manifest = extract_dir / "AppxManifest.xml"
    if not manifest.is_file():
        # MSIX bundle: contains nested .msix files; pick the first one.
        for sub in extract_dir.glob("*.msix") :
            try:
                with zipfile.ZipFile(sub) as zsub:
                    zsub.extractall(extract_dir / sub.stem)
                cand = extract_dir / sub.stem / "AppxManifest.xml"
                if cand.is_file():
                    manifest = cand
                    break
            except zipfile.BadZipFile:
                continue
    if not manifest.is_file():
        raise RuntimeError("AppxManifest.xml not found")

    try:
        tree = ET.parse(manifest)
        root = tree.getroot()
    except (ET.ParseError, OSError) as e:
        raise RuntimeError(f"AppxManifest parse failed: {e}") from e

    app = AppXApp()
    identity = root.find("ax:Identity", APPX_NS)
    if identity is not None:
        app.package_name = identity.get("Name", "")
        app.publisher = identity.get("Publisher", "")
        app.version = identity.get("Version", "")
        arch = identity.get("ProcessorArchitecture")
        if arch:
            app.architectures = [arch]

    for cap_elem in root.iter():
        tag = cap_elem.tag.rsplit("}", 1)[-1]
        if tag in ("Capability", "DeviceCapability", "uap:Capability", "rescap:Capability"):
            name = cap_elem.get("Name")
            if name and name not in app.capabilities:
                app.capabilities.append(name)

    apps = root.find("ax:Applications", APPX_NS)
    if apps is not None:
        for a in apps.findall("ax:Application", APPX_NS):
            app.applications.append({
                "id": a.get("Id", ""),
                "executable": a.get("Executable", ""),
                "entry_point": a.get("EntryPoint", ""),
            })

    deps = root.find("ax:Dependencies", APPX_NS)
    if deps is not None:
        for d in deps.findall("ax:PackageDependency", APPX_NS):
            app.dependencies.append({
                "name": d.get("Name", ""),
                "min_version": d.get("MinVersion", ""),
                "publisher": d.get("Publisher", ""),
            })

    findings: list[dict[str, Any]] = []
    for cap in app.capabilities:
        if cap in RISKY_CAPS:
            findings.append({
                "rule": f"appx_capability_{cap}",
                "severity": "high",
                "title": f"위험 capability 선언: {cap}",
                "description": RISKY_CAPS[cap],
                "cwe": "CWE-269",
            })

    return app, findings
