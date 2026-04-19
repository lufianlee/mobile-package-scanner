from __future__ import annotations

import logging
import plistlib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)

TEXT_EXTS = {
    ".plist", ".json", ".txt", ".xml", ".js", ".html", ".css",
    ".strings", ".mobileprovision", ".entitlements",
}
MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_FILES_TO_EXTRACT = 5000


@dataclass
class IOSApp:
    bundle_id: str = ""
    app_name: str = ""
    version: str = ""
    build: str = ""
    min_os: str = ""
    platforms: list[str] = field(default_factory=list)
    url_schemes: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)  # NS*UsageDescription keys
    ats: dict = field(default_factory=dict)
    binary_strings: list[str] = field(default_factory=list)
    binary_libraries: list[str] = field(default_factory=list)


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


def _find_app_bundle(extract_root: Path) -> Path | None:
    payload = extract_root / "Payload"
    if not payload.is_dir():
        return None
    for entry in payload.iterdir():
        if entry.is_dir() and entry.suffix == ".app":
            return entry
    return None


def _load_plist(path: Path) -> dict:
    try:
        with path.open("rb") as f:
            data = plistlib.load(f)
        return data if isinstance(data, dict) else {}
    except (plistlib.InvalidFileException, OSError, ValueError) as e:
        log.warning("plist load failed %s: %s", path, e)
        return {}


def _extract_macho(binary_path: Path) -> tuple[list[str], list[str]]:
    """Return (printable strings, linked libraries) from a Mach-O binary via lief."""
    strings: list[str] = []
    libs: list[str] = []
    try:
        import lief
    except ImportError as e:
        log.warning("lief import failed: %s", e)
        return strings, libs

    try:
        fat = lief.MachO.parse(str(binary_path))
    except Exception as e:
        log.warning("lief MachO.parse failed: %s", e)
        return strings, libs
    if fat is None:
        return strings, libs

    try:
        binaries = list(fat) if hasattr(fat, "__iter__") else [fat]
    except Exception:
        binaries = [fat]

    interesting = {"__cstring", "__cfstring", "__objc_classname",
                   "__objc_methname", "__oslogstring"}
    for b in binaries:
        try:
            for section in getattr(b, "sections", []):
                if getattr(section, "name", "") not in interesting:
                    continue
                try:
                    raw = bytes(section.content)
                except (TypeError, ValueError):
                    continue
                for chunk in raw.split(b"\x00"):
                    try:
                        s = chunk.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    if 6 <= len(s) <= 512 and s.isprintable():
                        strings.append(s)
            for lib in getattr(b, "libraries", []) or []:
                name = getattr(lib, "name", None)
                if name:
                    libs.append(name)
        except Exception as e:
            log.warning("MachO section walk failed: %s", e)
    return strings, libs


def parse_ipa(ipa_path: Path, extract_dir: Path) -> tuple[IOSApp, Path | None]:
    """Unzip IPA into extract_dir; parse Info.plist + main Mach-O binary."""
    extract_dir.mkdir(parents=True, exist_ok=True)
    try:
        zf = zipfile.ZipFile(ipa_path)
    except zipfile.BadZipFile as e:
        raise RuntimeError(f"Invalid IPA archive: {e}") from e

    with zf:
        count = 0
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.file_size > MAX_FILE_SIZE * 10:
                continue
            target = _safe_target(extract_dir, info.filename)
            if target is None:
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, target.open("wb") as dst:
                    dst.write(src.read())
            except (zipfile.BadZipFile, OSError) as e:
                log.debug("skip %s: %s", info.filename, e)
                continue
            count += 1
            if count >= MAX_FILES_TO_EXTRACT:
                break

    bundle = _find_app_bundle(extract_dir)
    if not bundle:
        raise RuntimeError("No .app bundle found inside Payload/")

    info_plist = _load_plist(bundle / "Info.plist")

    url_schemes: list[str] = []
    for url_type in info_plist.get("CFBundleURLTypes", []) or []:
        if isinstance(url_type, dict):
            url_schemes.extend(url_type.get("CFBundleURLSchemes", []) or [])

    permissions = sorted(
        k for k in info_plist
        if k.startswith("NS") and k.endswith("UsageDescription")
    )

    app = IOSApp(
        bundle_id=info_plist.get("CFBundleIdentifier", "") or "",
        app_name=(
            info_plist.get("CFBundleDisplayName")
            or info_plist.get("CFBundleName")
            or ""
        ),
        version=info_plist.get("CFBundleShortVersionString", "") or "",
        build=str(info_plist.get("CFBundleVersion", "") or ""),
        min_os=info_plist.get("MinimumOSVersion", "") or "",
        platforms=info_plist.get("CFBundleSupportedPlatforms", []) or [],
        url_schemes=url_schemes,
        permissions=permissions,
        ats=info_plist.get("NSAppTransportSecurity", {}) or {},
    )

    binary_path: Path | None = None
    exec_name = info_plist.get("CFBundleExecutable")
    if exec_name:
        candidate = bundle / exec_name
        if candidate.is_file():
            binary_path = candidate
            strings, libs = _extract_macho(candidate)
            app.binary_strings = strings
            app.binary_libraries = libs

    return app, binary_path


def collect_text_files(bundle_path: Path) -> list[Path]:
    """Collect text-like files inside the .app bundle for regex scanning."""
    out: list[Path] = []
    if not bundle_path.is_dir():
        return out
    for p in bundle_path.rglob("*"):
        try:
            if not p.is_file():
                continue
            if p.suffix.lower() not in TEXT_EXTS:
                continue
            if p.stat().st_size > MAX_FILE_SIZE:
                continue
        except OSError as e:
            log.debug("stat failed on %s: %s", p, e)
            continue
        out.append(p)
    return out
