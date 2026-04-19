"""Source-archive analysis (Java / Kotlin / Swift / Objective-C source ZIPs).

Detects whether the ZIP carries Android, iOS, or mixed source by scanning for
characteristic files (AndroidManifest.xml, Info.plist, *.gradle, *.swift, etc.)
and runs:
  - SAST (libsast) over the source files
  - Hardcoded-files / URL extraction / regex secret scan
  - Gradle / Podfile dependency parsing
"""
from __future__ import annotations

import logging
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

ANDROID_MARKERS = (
    "AndroidManifest.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "/src/main/java/",
    "/src/main/kotlin/",
)
IOS_MARKERS = (
    "Info.plist",
    "Podfile",
    "Package.swift",
    "Cartfile",
    ".xcodeproj/",
    ".xcworkspace/",
)
TEXT_EXTS = {
    ".java", ".kt", ".kts", ".swift", ".m", ".mm", ".h", ".c", ".cpp",
    ".gradle", ".groovy", ".xml", ".plist", ".json", ".yml", ".yaml",
    ".properties", ".txt", ".md", ".js", ".ts", ".html", ".css",
    "Podfile", "Cartfile",
}
MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_FILES = 8000


@dataclass
class SourceArchive:
    detected_platform: str = "unknown"  # android | ios | mixed | unknown
    extracted_root: Path = Path()
    text_files: list[Path] = field(default_factory=list)
    markers: list[str] = field(default_factory=list)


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


def detect_and_extract(zip_path: Path, dest: Path) -> SourceArchive:
    dest.mkdir(parents=True, exist_ok=True)
    arc = SourceArchive(extracted_root=dest)
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as e:
        raise RuntimeError(f"Invalid ZIP archive: {e}") from e

    android_hits: int = 0
    ios_hits: int = 0
    written = 0
    with zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size > MAX_FILE_SIZE:
                continue
            target = _safe_target(dest, info.filename)
            if target is None:
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, target.open("wb") as out:
                    out.write(src.read())
            except (zipfile.BadZipFile, OSError):
                continue
            written += 1
            if written >= MAX_FILES:
                break

            name_lower = info.filename.lower()
            for m in ANDROID_MARKERS:
                if m.lower() in name_lower:
                    android_hits += 1
                    if m not in arc.markers:
                        arc.markers.append(m)
            for m in IOS_MARKERS:
                if m.lower() in name_lower:
                    ios_hits += 1
                    if m not in arc.markers:
                        arc.markers.append(m)

            ext = target.suffix.lower()
            base_name = target.name
            if ext in TEXT_EXTS or base_name in TEXT_EXTS:
                arc.text_files.append(target)

    if android_hits and ios_hits:
        arc.detected_platform = "mixed"
    elif android_hits:
        arc.detected_platform = "android"
    elif ios_hits:
        arc.detected_platform = "ios"
    return arc
