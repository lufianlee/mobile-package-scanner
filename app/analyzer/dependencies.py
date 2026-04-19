"""Dependency / SBOM extraction from Gradle / Podfile / Cartfile / Package.swift."""
from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

# implementation 'group:artifact:version' / api "g:a:v" / kapt(...) etc.
GRADLE_DEP_RE = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|kapt|annotationProcessor|"""
    r"""ksp|testImplementation|androidTestImplementation)"""
    r"""\s*[\(\s]\s*['"]([^'"\s]+:[^'"\s]+:[^'"\s]+)['"]""",
    re.MULTILINE,
)
GRADLE_KOTLIN_DEP_RE = re.compile(
    r"""(?:implementation|api|kapt|ksp)\s*\(\s*['"]([^'"\s]+:[^'"\s]+:[^'"\s]+)['"]""",
)
POD_RE = re.compile(
    r"""^\s*pod\s+['"]([^'"\s,]+)['"](?:\s*,\s*['"]([^'"\s]+)['"])?""",
    re.MULTILINE,
)
CART_RE = re.compile(
    r"""^\s*(?:github|git|binary)\s+"([^"]+)"\s*(\S+)?""",
    re.MULTILINE,
)
SPM_PKG_RE = re.compile(
    r'\.package\s*\(\s*url:\s*"([^"]+)"\s*,\s*from:\s*"([^"]+)"'
)


def parse_gradle(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for m in GRADLE_DEP_RE.finditer(text):
        coord = m.group(1)
        if coord in seen:
            continue
        seen.add(coord)
        try:
            grp, art, ver = coord.split(":", 2)
        except ValueError:
            continue
        out.append({"group": grp, "artifact": art, "version": ver, "source": "gradle"})
    for m in GRADLE_KOTLIN_DEP_RE.finditer(text):
        coord = m.group(1)
        if coord in seen:
            continue
        seen.add(coord)
        try:
            grp, art, ver = coord.split(":", 2)
        except ValueError:
            continue
        out.append({"group": grp, "artifact": art, "version": ver, "source": "gradle.kts"})
    return out


def parse_podfile(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for m in POD_RE.finditer(text):
        out.append({
            "name": m.group(1),
            "version": m.group(2) or "",
            "source": "Podfile",
        })
    return out


def parse_cartfile(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for m in CART_RE.finditer(text):
        out.append({
            "name": m.group(1),
            "version": m.group(2) or "",
            "source": "Cartfile",
        })
    return out


def parse_spm(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for m in SPM_PKG_RE.finditer(text):
        out.append({
            "url": m.group(1),
            "version": m.group(2),
            "source": "Package.swift",
        })
    return out


def scan(extract_root: Path) -> dict[str, Any]:
    """Walk extract_root looking for dependency manifests; return aggregated list."""
    result: dict[str, Any] = {
        "gradle": [], "podfile": [], "cartfile": [], "spm": [], "files": [],
    }
    if not extract_root.is_dir():
        return result

    for p in extract_root.rglob("*"):
        try:
            if not p.is_file():
                continue
            name = p.name
            if name in ("build.gradle", "build.gradle.kts", "settings.gradle",
                        "settings.gradle.kts"):
                txt = p.read_text(encoding="utf-8", errors="replace")
                deps = parse_gradle(txt)
                if deps:
                    result["gradle"].extend(deps)
                    result["files"].append(str(p))
            elif name == "Podfile":
                deps = parse_podfile(p.read_text(encoding="utf-8", errors="replace"))
                if deps:
                    result["podfile"].extend(deps)
                    result["files"].append(str(p))
            elif name == "Cartfile":
                deps = parse_cartfile(p.read_text(encoding="utf-8", errors="replace"))
                if deps:
                    result["cartfile"].extend(deps)
                    result["files"].append(str(p))
            elif name == "Package.swift":
                deps = parse_spm(p.read_text(encoding="utf-8", errors="replace"))
                if deps:
                    result["spm"].extend(deps)
                    result["files"].append(str(p))
        except (OSError, ValueError) as e:
            log.debug("dep parse skip %s: %s", p, e)
            continue

    return result
