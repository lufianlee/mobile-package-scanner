from __future__ import annotations

import json
import logging
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

TEXT_EXTS = {
    ".xml", ".json", ".txt", ".properties", ".conf", ".yaml", ".yml",
    ".js", ".html", ".css", ".ini", ".md", ".cfg", ".plist",
    ".smali", ".kt", ".java",
}
SKIP_DIR_PREFIXES = ("META-INF/", "kotlin/", "androidx/", "com/google/android/", "lib/")
MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_FILES_TO_EXTRACT = 5000

PRINTABLE_BYTES = re.compile(rb"[\x20-\x7e\xa1-\xff]{6,512}")


@dataclass
class AndroidApp:
    package_name: str = ""
    app_name: str = ""
    version_name: str = ""
    version_code: str = ""
    main_activity: str = ""
    permissions: list[str] = field(default_factory=list)
    activities: list[dict] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)
    receivers: list[dict] = field(default_factory=list)
    providers: list[dict] = field(default_factory=list)
    min_sdk: str = ""
    target_sdk: str = ""
    dex_strings: list[str] = field(default_factory=list)


def _extract_printable_strings(data: bytes, *, min_len: int = 6, max_len: int = 512) -> list[str]:
    """Cheap binary-strings extractor (no androguard DEX parser dependency)."""
    out: list[str] = []
    for m in PRINTABLE_BYTES.finditer(data):
        chunk = m.group()
        if min_len <= len(chunk) <= max_len:
            try:
                out.append(chunk.decode("utf-8", errors="replace"))
            except UnicodeDecodeError:
                continue
    return out


def _components_from_manifest(xml_root, tag: str) -> list[dict]:
    """Extract component info including exported flag from AndroidManifest.xml."""
    if xml_root is None:
        return []
    out: list[dict] = []
    for elem in xml_root.iter(tag):
        name = elem.get(f"{ANDROID_NS}name", "")
        exported_attr = elem.get(f"{ANDROID_NS}exported")
        intent_filter = elem.find("intent-filter") is not None
        if exported_attr is None:
            is_exported = intent_filter
        else:
            is_exported = str(exported_attr).lower() == "true"
        out.append({
            "name": name,
            "exported": is_exported,
            "has_intent_filter": intent_filter,
            "permission": elem.get(f"{ANDROID_NS}permission"),
        })
    return out


def prepare_android_input(input_path: Path, workdir: Path) -> tuple[Path, list[Path]]:
    """Normalize Android input. Returns (primary_apk, all_apks).

    - .apk          → (path, [path])
    - .xapk / .apks → unzip into workdir, locate base APK via manifest.json or
                      largest-.apk heuristic, return (base, [all .apk files])
    """
    suffix = input_path.suffix.lower()
    if suffix == ".apk":
        return input_path, [input_path]

    if suffix not in {".xapk", ".apks", ".aab"}:
        # Best-effort: treat unknown as plain APK
        return input_path, [input_path]

    extract_to = workdir / "bundle"
    extract_to.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(input_path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                target = _safe_target(extract_to, info.filename)
                if target is None:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with zf.open(info) as src, target.open("wb") as dst:
                        dst.write(src.read())
                except (zipfile.BadZipFile, OSError) as e:
                    log.debug("xapk skip %s: %s", info.filename, e)
    except zipfile.BadZipFile as e:
        raise RuntimeError(f"Invalid {suffix} archive: {e}") from e

    all_apks = sorted(extract_to.rglob("*.apk"))
    # AAB (App Bundle) doesn't contain APKs directly. Synthesize a base APK
    # from base/manifest/AndroidManifest.xml + base/dex/*.dex + base/res/.
    if not all_apks and suffix == ".aab":
        base_dir = extract_to / "base"
        if base_dir.is_dir():
            synthetic = _synthesize_apk_from_aab(base_dir, extract_to / "base.apk")
            if synthetic is not None:
                all_apks = [synthetic]
    if not all_apks:
        raise RuntimeError(f"No APK files found inside {suffix} bundle")

    # Locate base APK
    base_apk: Path | None = None

    manifest_json = extract_to / "manifest.json"
    if manifest_json.is_file():
        try:
            with manifest_json.open("r", encoding="utf-8") as f:
                manifest = json.load(f)
            for entry in manifest.get("split_apks") or []:
                if isinstance(entry, dict) and entry.get("id") == "base":
                    name = entry.get("file")
                    if name:
                        cand = extract_to / name
                        if cand.is_file():
                            base_apk = cand
                            break
            if base_apk is None and manifest.get("package_name"):
                cand = extract_to / f"{manifest['package_name']}.apk"
                if cand.is_file():
                    base_apk = cand
        except (json.JSONDecodeError, OSError) as e:
            log.warning("xapk manifest.json parse failed: %s", e)

    if base_apk is None:
        # APKS (bundletool) often uses base.apk; otherwise pick the largest.
        for cand_name in ("base.apk", "base-master.apk"):
            cand = extract_to / cand_name
            if cand.is_file():
                base_apk = cand
                break
    if base_apk is None:
        base_apk = max(all_apks, key=lambda p: p.stat().st_size)

    log.info(
        "android bundle %s: base=%s, total apks=%d",
        input_path.name, base_apk.name, len(all_apks),
    )
    return base_apk, all_apks


def parse_apk(apk_path: Path) -> AndroidApp:
    """Parse APK metadata and extract DEX strings using androguard.

    On success the returned AndroidApp has an `_apk` attribute (private) holding
    the underlying androguard APK instance so downstream analyzers (resolver,
    certs, backup rules) can reuse the parsed state instead of re-opening.
    """
    try:
        from androguard.core.apk import APK
    except ImportError as e:
        raise RuntimeError(f"androguard import failed: {e}") from e

    try:
        a = APK(str(apk_path))
    except Exception as e:
        raise RuntimeError(f"androguard failed to open APK: {e}") from e

    xml_root = None
    try:
        xml_root = a.get_android_manifest_xml()
    except Exception as e:
        log.warning("manifest XML parse failed: %s", e)

    # activity + activity-alias are treated as one pool for exported analysis
    activities = _components_from_manifest(xml_root, "activity")
    aliases = _components_from_manifest(xml_root, "activity-alias")
    for alias in aliases:
        alias["is_alias"] = True

    app = AndroidApp(
        package_name=a.get_package() or "",
        app_name=(a.get_app_name() or "") if hasattr(a, "get_app_name") else "",
        version_name=a.get_androidversion_name() or "",
        version_code=str(a.get_androidversion_code() or ""),
        main_activity=a.get_main_activity() or "",
        permissions=sorted(set(a.get_permissions() or [])),
        activities=activities + aliases,
        services=_components_from_manifest(xml_root, "service"),
        receivers=_components_from_manifest(xml_root, "receiver"),
        providers=_components_from_manifest(xml_root, "provider"),
        min_sdk=str(a.get_min_sdk_version() or ""),
        target_sdk=str(a.get_target_sdk_version() or ""),
    )
    # Attach the parsed APK instance so downstream analyzers (arsc_resolver,
    # backup_rules, file_provider) can reuse it without re-opening the file.
    app._apk = a  # type: ignore[attr-defined]

    try:
        for dex_bytes in a.get_all_dex():
            app.dex_strings.extend(_extract_printable_strings(dex_bytes))
    except Exception as e:
        log.warning("DEX string extraction failed: %s", e)

    return app


def _synthesize_apk_from_aab(base_dir: Path, dest_apk: Path) -> Path | None:
    """Create a flat APK zip from an AAB's `base/` module so androguard can parse it."""
    manifest = base_dir / "manifest" / "AndroidManifest.xml"
    if not manifest.is_file():
        log.warning("AAB base/manifest/AndroidManifest.xml missing — cannot synthesize APK")
        return None
    try:
        with zipfile.ZipFile(dest_apk, "w", compression=zipfile.ZIP_DEFLATED) as z:
            # Manifest at zip root
            z.write(manifest, "AndroidManifest.xml")
            # DEX files
            dex_dir = base_dir / "dex"
            if dex_dir.is_dir():
                for dex in sorted(dex_dir.glob("*.dex")):
                    z.write(dex, dex.name)
            # Resources / assets — preserve relative paths under base/
            for sub in ("res", "assets", "root"):
                src = base_dir / sub
                if not src.is_dir():
                    continue
                for f in src.rglob("*"):
                    if not f.is_file():
                        continue
                    arc = str(f.relative_to(base_dir))
                    z.write(f, arc)
            # resources.pb in AAB → resources.arsc equivalent isn't trivial;
            # we ship resources.pb as-is (best-effort).
            res_pb = base_dir / "resources.pb"
            if res_pb.is_file():
                z.write(res_pb, "resources.pb")
    except (OSError, zipfile.BadZipFile) as e:
        log.warning("AAB → APK synthesis failed: %s", e)
        return None
    return dest_apk


def _safe_target(extract_dir: Path, member_name: str) -> Path | None:
    """Resolve a zip member name safely under extract_dir, or None if unsafe."""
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


def extract_apk_files(apk_path: Path, dest: Path) -> list[Path]:
    """Unzip text-like APK contents into dest. Returns list of extracted text files."""
    dest.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    try:
        zf = zipfile.ZipFile(apk_path)
    except zipfile.BadZipFile as e:
        raise RuntimeError(f"Invalid APK archive: {e}") from e

    with zf:
        count = 0
        for info in zf.infolist():
            if info.is_dir():
                continue
            if any(info.filename.startswith(p) for p in SKIP_DIR_PREFIXES):
                continue
            if info.file_size > MAX_FILE_SIZE:
                continue
            target = _safe_target(dest, info.filename)
            if target is None:
                log.debug("skip unsafe path: %s", info.filename)
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, target.open("wb") as dst:
                    dst.write(src.read())
            except (zipfile.BadZipFile, OSError) as e:
                log.debug("skip %s: %s", info.filename, e)
                continue
            suffix = target.suffix.lower()
            if suffix in TEXT_EXTS:
                extracted.append(target)
            count += 1
            if count >= MAX_FILES_TO_EXTRACT:
                log.info("file extraction cap %d hit; stopping", MAX_FILES_TO_EXTRACT)
                break
    return extracted
