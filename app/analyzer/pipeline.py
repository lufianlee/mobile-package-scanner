from __future__ import annotations

import logging
import tempfile
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlmodel import Session

from app.analyzer import (
    android,
    android_cert,
    android_libs,
    applink,
    appx,
    arsc_resolver,
    attack_surface,
    backup_rules,
    code_sast,
    dependencies,
    file_provider,
    hardcoded_files,
    ios,
    ios_ats,
    ios_binary_sec,
    manifest_security,
    network_security,
    perm_code_mapping,
    permissions_db,
    provisioning_profile,
    scoring,
    sensitive_api,
    source_zip,
    strings_xml,
    trackers,
    url_extractor,
)
from app.concurrency import scan_slot
from app.analyzer.entropy import is_high_entropy
from app.analyzer.regex_scanner import (
    Candidate,
    Rule,
    load_rules,
    mask,
    scan_strings,
    scan_text,
)
from app.llm.client import LLMClient, LLMError
from app.llm.secret_classifier import classify_candidates
from app.llm.structural_analyzer import analyze_structure
from app.config import settings
from app.db import engine
from app.models import LLMMode, Platform, Scan, ScanStatus

log = logging.getLogger(__name__)

# Mach-O `__cstring` extraction can produce huge string tables; cap at sane number.
MAX_BINARY_STRINGS = 50_000


def detect_platform(filename: str) -> Platform:
    lower = filename.lower()
    if lower.endswith((".apk", ".xapk", ".apks", ".aab")):
        return Platform.ANDROID
    if lower.endswith(".ipa"):
        return Platform.IOS
    if lower.endswith((".appx", ".msix", ".appxbundle")):
        return Platform.WINDOWS
    if lower.endswith(".zip"):
        return Platform.SOURCE
    raise ValueError(f"Unsupported file type: {filename}")


def _update(scan_id: int, **fields: Any) -> None:
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            log.warning("scan %s vanished mid-update", scan_id)
            return
        for k, v in fields.items():
            setattr(scan, k, v)
        s.add(scan)
        s.commit()


def _cand_to_dict(c: Candidate) -> dict[str, Any]:
    d = asdict(c)
    d.pop("context", None)
    return d


def _entropy_candidates(strings: list[str], source_label: str) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    for s in strings:
        if s in seen or not is_high_entropy(s, threshold=settings.entropy_threshold):
            continue
        seen.add(s)
        out.append(Candidate(
            rule_id="entropy_high",
            category="unknown_entropy",
            description="High-entropy string (possible secret)",
            severity="low",
            value=s,
            masked_value=mask(s),
            file_path=source_label,
            line_number=0,
            context=s[:200],
            line_text=s[:400],
            key="",
        ))
    return out


def _regex_candidates(files: list[Path], root: Path, rules: list[Rule]) -> list[Candidate]:
    out: list[Candidate] = []
    base = root.resolve()
    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            log.debug("cannot read %s: %s", fp, e)
            continue
        try:
            rel = str(fp.resolve().relative_to(base))
        except ValueError:
            rel = str(fp)
        out.extend(scan_text(text, rel, rules))
    return out


def run_scan(scan_id: int) -> None:
    """Top-level background task entry point.

    Wrapped by scan_slot() so concurrent scans honor settings.max_concurrent_scans.
    """
    with scan_slot():
        _run_scan_inner(scan_id)


def _run_scan_inner(scan_id: int) -> None:
    with Session(engine) as s:
        scan = s.get(Scan, scan_id)
        if not scan:
            log.error("scan %s not found", scan_id)
            return
        suffix = Path(scan.filename).suffix
        upload_path = settings.uploads_dir / f"{scan.sha256}{suffix}"
        platform = scan.platform

    try:
        _update(scan_id, status=ScanStatus.EXTRACTING)
        with tempfile.TemporaryDirectory(prefix="apka-") as tmp:
            workdir = Path(tmp)
            if platform == Platform.ANDROID:
                _run_android(scan_id, upload_path, workdir)
            elif platform == Platform.IOS:
                _run_ios(scan_id, upload_path, workdir)
            elif platform == Platform.WINDOWS:
                _run_windows(scan_id, upload_path, workdir)
            elif platform == Platform.SOURCE:
                _run_source(scan_id, upload_path, workdir)
            else:
                raise RuntimeError(f"unsupported platform: {platform}")

        # Compute aggregate dashboard once everything else is persisted.
        with Session(engine) as s:
            sc = s.get(Scan, scan_id)
            if sc:
                sc.risk_dashboard = scoring.aggregate(sc)
                s.add(sc)
                s.commit()

        _update(
            scan_id,
            status=ScanStatus.COMPLETED,
            completed_at=datetime.utcnow(),
        )
    except Exception as e:
        log.exception("scan %s failed", scan_id)
        _update(
            scan_id,
            status=ScanStatus.FAILED,
            error=str(e),
            completed_at=datetime.utcnow(),
        )


# =======================================================================
# Android pipeline
# =======================================================================

def _run_android(scan_id: int, apk_path: Path, workdir: Path) -> None:
    base_apk, all_apks = android.prepare_android_input(apk_path, workdir)
    app = android.parse_apk(base_apk)
    _update(
        scan_id,
        app_name=app.app_name or None,
        package_name=app.package_name or None,
        version=app.version_name or None,
    )
    _update(scan_id, status=ScanStatus.SCANNING)

    # ---- extraction ----
    extract_to = workdir / "unpacked"
    files: list[Path] = []
    for i, apk in enumerate(all_apks):
        sub_dest = extract_to / f"apk_{i:02d}_{apk.stem}"
        try:
            files.extend(android.extract_apk_files(apk, sub_dest))
        except RuntimeError as e:
            log.warning("skip apk %s: %s", apk.name, e)

    # Aggregate DEX strings across the bundle
    dex_strings: list[str] = list(app.dex_strings)
    for apk in all_apks:
        if apk == base_apk:
            continue
        try:
            extra = android.parse_apk(apk)
            dex_strings.extend(extra.dex_strings)
        except RuntimeError as e:
            log.debug("skip dex parse for split %s: %s", apk.name, e)

    # ---- regex + entropy candidates (for L3 LLM filter) ----
    rules = load_rules()
    regex_cands = _regex_candidates(files, extract_to, rules)
    regex_cands.extend(scan_strings(dex_strings, "dex://strings", rules))
    entropy_cands = _entropy_candidates(dex_strings, "dex://strings")
    all_cands = regex_cands + entropy_cands

    # ---- manifest summary + structural ----
    manifest_summary = {
        "package": app.package_name,
        "version": app.version_name,
        "min_sdk": app.min_sdk,
        "target_sdk": app.target_sdk,
        "main_activity": app.main_activity,
        "activities_count": len(app.activities),
        "services_count": len(app.services),
        "receivers_count": len(app.receivers),
        "providers_count": len(app.providers),
    }
    exported = (
        [{"type": "activity", **c} for c in app.activities if c.get("exported")]
        + [{"type": "service", **c} for c in app.services if c.get("exported")]
        + [{"type": "receiver", **c} for c in app.receivers if c.get("exported")]
        + [{"type": "provider", **c} for c in app.providers if c.get("exported")]
    )
    pattern_hits = [
        {"rule": c.rule_id, "category": c.category,
         "file": c.file_path, "line": c.line_number}
        for c in regex_cands[:80]
    ]

    # ---- new analyzers ----
    parsed_apk = getattr(app, "_apk", None)
    xml_root = None
    if parsed_apk is not None:
        try:
            xml_root = parsed_apk.get_android_manifest_xml()
        except Exception as e:
            log.warning("manifest xml reload from cached APK failed: %s", e)
    if xml_root is None:
        try:
            from androguard.core.apk import APK as _APK
            parsed_apk = _APK(str(base_apk))
            xml_root = parsed_apk.get_android_manifest_xml()
        except Exception as e:
            log.warning("manifest xml reload failed: %s", e)

    # ARSC resolver — foundation for resolving @refs throughout
    resolver = arsc_resolver.ArscResolver(parsed_apk) if parsed_apk is not None else None

    # Resolve deep-links via resolver (schemes/hosts may be @refs)
    deep_links_inv = android_libs.deep_links(xml_root)
    if resolver is not None:
        for dl in deep_links_inv:
            dl["schemes"] = [resolver.resolve(s) for s in dl.get("schemes", [])]
            dl["hosts"]   = [resolver.resolve(h) for h in dl.get("hosts", [])]
            dl["paths"]   = [resolver.resolve(p) for p in dl.get("paths", [])]

    ms_findings = manifest_security.analyze_manifest(xml_root, app.package_name,
                                                     resolver=resolver)
    attack_surface_model = attack_surface.analyze(
        xml_root, app.package_name or "", resolver=resolver)
    manifest_meta = manifest_security.collect_metadata(xml_root, resolver=resolver)
    perms_classified = permissions_db.classify(app.permissions)
    nsc_result = network_security.analyze_all(extract_to)
    backup_result = backup_rules.analyze(xml_root, resolver)
    file_provider_result = file_provider.analyze(xml_root, resolver)
    libs_inv = android_libs.inventory(all_apks)
    cert_info = android_cert.analyze_certificates(str(base_apk))
    tracker_hits = trackers.detect(dex_strings + [str(p) for p in files])
    api_hits = sensitive_api.detect(dex_strings)
    hard_files = hardcoded_files.detect(extract_to)
    hard_files_findings = hardcoded_files.findings_from(hard_files)

    # Resolved meta-data values → feed through regex scanner so hidden Kakao
    # keys, Firebase app IDs, etc. surface as real findings.
    resolved_md_cands: list[Candidate] = []
    resolved_md_secrets: list[dict] = []
    for md in manifest_meta.get("meta_data", []):
        name = md.get("name") or ""
        resolved_val = md.get("resolved") or md.get("raw") or ""
        if not name or not isinstance(resolved_val, str) or not resolved_val:
            continue
        if resolved_val.startswith("@") or resolved_val.startswith("res/"):
            continue
        # Build a synthetic "key = value" line so the regex scanner's
        # _extract_key_before() gives us the proper key context.
        synthetic_line = f'{name} = "{resolved_val}"'
        hits = scan_text(synthetic_line, f"manifest://meta-data/{name}", rules)
        resolved_md_cands.extend(hits)
        # Also record as a high-signal finding even if no regex rule matches,
        # when the key name strongly suggests a secret.
        lower = name.lower()
        if any(tok in lower for tok in ("key", "secret", "token", "app_id",
                                         "appid", "app.key", "sdk.key")):
            resolved_md_secrets.append({
                "meta_name": name,
                "value": resolved_val,
                "length": len(resolved_val),
                "source": "android_manifest_meta_data",
            })
    regex_cands.extend(resolved_md_cands)
    # Indicators: tag DEX strings + each text file with their source label
    indicator_input: list[tuple[str, str]] = [("dex://strings", s) for s in dex_strings]
    for fp in files[:2000]:
        try:
            txt = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            rel = str(fp.resolve().relative_to(extract_to.resolve()))
        except ValueError:
            rel = str(fp)
        indicator_input.append((rel, txt))
    indicators = url_extractor.extract_indicators(indicator_input)
    sast_result = code_sast.run_sast("android", extract_to)
    strings_res = strings_xml.analyze(extract_to)
    perm_code = perm_code_mapping.map(app.permissions, dex_strings)
    deps_result = dependencies.scan(extract_to)
    # Optional network probe (off by default). Pass primary cert SHA-256 if available.
    cert_sha = ""
    if cert_info.get("certificates"):
        cert_sha = cert_info["certificates"][0].get("sha256", "") or ""
    applink_result = applink.verify(deep_links_inv, app.package_name, cert_sha)

    # ---- persist L1/L2/static results ----
    _update(
        scan_id,
        regex_candidates=[_cand_to_dict(c) for c in regex_cands],
        entropy_candidates=[_cand_to_dict(c) for c in entropy_cands],
        manifest_findings={
            "summary": manifest_summary,
            "permissions": app.permissions,
            "exported": exported,
            "activities": app.activities,
            "services": app.services,
            "receivers": app.receivers,
            "providers": app.providers,
        },
        manifest_security=ms_findings + hard_files_findings
                          + backup_result.get("findings", [])
                          + file_provider_result.get("findings", []),
        permissions=perms_classified,
        network_security_config=nsc_result,
        deep_links=deep_links_inv,
        libraries={"android": libs_inv},
        certificates=cert_info,
        trackers=tracker_hits,
        sensitive_apis=api_hits,
        hardcoded_files=hard_files,
        network_indicators=indicators,
        code_sast=sast_result,
        strings_resources=strings_res,
        perm_code_map=perm_code,
        dependencies=deps_result,
        applink_results=applink_result,
        backup_rules=backup_result,
        file_provider=file_provider_result,
        manifest_metadata=manifest_meta,
        resolved_metadata_secrets=resolved_md_secrets,
        attack_surface=attack_surface_model,
    )

    # ---- L3 LLM filter ----
    _maybe_run_llm(
        scan_id=scan_id,
        platform="android",
        package=app.package_name,
        version=app.version_name,
        manifest_summary=manifest_summary,
        exported_components=exported,
        permissions=app.permissions,
        pattern_hits=pattern_hits,
        candidates=all_cands,
    )


# =======================================================================
# iOS pipeline
# =======================================================================

def _run_ios(scan_id: int, ipa_path: Path, workdir: Path) -> None:
    extract_to = workdir / "unpacked"
    app, binary_path = ios.parse_ipa(ipa_path, extract_to)
    _update(
        scan_id,
        app_name=app.app_name or None,
        package_name=app.bundle_id or None,
        version=app.version or None,
    )
    _update(scan_id, status=ScanStatus.SCANNING)

    bundle = next(
        (p for p in (extract_to / "Payload").iterdir()
         if p.is_dir() and p.suffix == ".app"),
        None,
    ) if (extract_to / "Payload").is_dir() else None
    text_files = ios.collect_text_files(bundle) if bundle else []

    rules = load_rules()
    regex_cands = _regex_candidates(text_files, extract_to, rules)
    macho_strings = app.binary_strings[:MAX_BINARY_STRINGS]
    regex_cands.extend(scan_strings(macho_strings, "macho://cstring", rules))
    entropy_cands = _entropy_candidates(macho_strings, "macho://cstring")
    all_cands = regex_cands + entropy_cands

    manifest_summary = {
        "bundle_id": app.bundle_id,
        "version": app.version,
        "build": app.build,
        "min_os": app.min_os,
        "platforms": app.platforms,
        "ats": app.ats,
        "url_schemes_count": len(app.url_schemes),
    }
    exported = [{"type": "url_scheme", "name": s} for s in app.url_schemes]
    pattern_hits = [
        {"rule": c.rule_id, "category": c.category,
         "file": c.file_path, "line": c.line_number}
        for c in regex_cands[:80]
    ]

    # New analyzers
    binary_result = ios_binary_sec.analyze_binary(binary_path) if binary_path else \
        {"flags": {}, "findings": [], "errors": ["no binary found"]}
    ats_result = ios_ats.analyze_ats(app.ats)
    framework_list = ios_ats.list_frameworks(bundle) if bundle else []
    hard_files = hardcoded_files.detect(extract_to)
    hard_files_findings = hardcoded_files.findings_from(hard_files)
    indicator_input: list[tuple[str, str]] = [("macho://cstring", s) for s in macho_strings]
    for fp in text_files[:2000]:
        try:
            txt = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            rel = str(fp.resolve().relative_to(extract_to.resolve()))
        except ValueError:
            rel = str(fp)
        indicator_input.append((rel, txt))
    indicators = url_extractor.extract_indicators(indicator_input)
    sast_result = code_sast.run_sast("ios", extract_to)
    deps_result = dependencies.scan(extract_to)
    profiles = provisioning_profile.find_and_parse(bundle) if bundle else []

    _update(
        scan_id,
        regex_candidates=[_cand_to_dict(c) for c in regex_cands],
        entropy_candidates=[_cand_to_dict(c) for c in entropy_cands],
        manifest_findings={
            "summary": manifest_summary,
            "permissions": app.permissions,
            "url_schemes": app.url_schemes,
        },
        manifest_security=hard_files_findings,
        libraries={"ios_frameworks": framework_list,
                   "linked_libraries": app.binary_libraries[:200]},
        hardcoded_files=hard_files,
        network_indicators=indicators,
        code_sast=sast_result,
        binary_security=binary_result,
        ats_analysis=ats_result,
        dependencies=deps_result,
        provisioning_profiles=profiles,
        attack_surface=attack_surface.analyze_ios(app.url_schemes, app.bundle_id or ""),
    )

    _maybe_run_llm(
        scan_id=scan_id,
        platform="ios",
        package=app.bundle_id,
        version=app.version,
        manifest_summary=manifest_summary,
        exported_components=exported,
        permissions=app.permissions,
        pattern_hits=pattern_hits,
        candidates=all_cands,
    )


# =======================================================================
# Windows AppX / MSIX pipeline (limited)
# =======================================================================

def _run_windows(scan_id: int, appx_path: Path, workdir: Path) -> None:
    extract_to = workdir / "unpacked"
    app, findings = appx.parse_appx(appx_path, extract_to)
    _update(
        scan_id,
        app_name=app.package_name or None,
        package_name=app.package_name or None,
        version=app.version or None,
    )
    _update(
        scan_id,
        status=ScanStatus.SCANNING,
        appx_info={
            "publisher": app.publisher,
            "architectures": app.architectures,
            "capabilities": app.capabilities,
            "applications": app.applications,
            "dependencies": app.dependencies,
        },
        manifest_security=findings,
    )

    # No LLM stage for Windows — kept minimal. Still aggregate dashboard later.


# =======================================================================
# Source ZIP pipeline
# =======================================================================

def _run_source(scan_id: int, zip_path: Path, workdir: Path) -> None:
    arc = source_zip.detect_and_extract(zip_path, workdir / "source")
    _update(
        scan_id,
        app_name=Path(zip_path).stem or None,
        source_archive={
            "detected_platform": arc.detected_platform,
            "markers": arc.markers,
            "text_files_count": len(arc.text_files),
        },
    )
    _update(scan_id, status=ScanStatus.SCANNING)

    rules = load_rules()
    regex_cands = _regex_candidates(arc.text_files, arc.extracted_root, rules)

    # Build indicator input as (rel, text) tuples
    indicator_input: list[tuple[str, str]] = []
    for fp in arc.text_files[:3000]:
        try:
            txt = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            rel = str(fp.resolve().relative_to(arc.extracted_root.resolve()))
        except ValueError:
            rel = str(fp)
        indicator_input.append((rel, txt))
    indicators = url_extractor.extract_indicators(indicator_input)

    # SAST: pick the right rule pack (or both for mixed)
    sast_platforms = []
    if arc.detected_platform in ("android", "mixed"):
        sast_platforms.append("android")
    if arc.detected_platform in ("ios", "mixed"):
        sast_platforms.append("ios")
    if not sast_platforms:
        sast_platforms = ["android", "ios"]
    sast_findings: list[dict] = []
    files_scanned = 0
    rule_packs: set[str] = set()
    sast_errors: list[str] = []
    for plat in sast_platforms:
        r = code_sast.run_sast(plat, arc.extracted_root)
        sast_findings.extend(r.get("findings", []))
        files_scanned += r.get("files_scanned", 0)
        rule_packs.update(r.get("rule_packs", []))
        sast_errors.extend(r.get("errors", []))
    sast_result = {
        "findings": sast_findings, "files_scanned": files_scanned,
        "rule_packs": sorted(rule_packs), "errors": sast_errors,
    }

    deps_result = dependencies.scan(arc.extracted_root)
    hard_files = hardcoded_files.detect(arc.extracted_root)
    hard_files_findings = hardcoded_files.findings_from(hard_files)

    # No DEX strings → entropy candidates only from regex value pool
    entropy_cands = _entropy_candidates(
        [c.value for c in regex_cands if len(c.value) >= 20], "src://strings"
    )

    _update(
        scan_id,
        regex_candidates=[_cand_to_dict(c) for c in regex_cands],
        entropy_candidates=[_cand_to_dict(c) for c in entropy_cands],
        manifest_security=hard_files_findings,
        network_indicators=indicators,
        code_sast=sast_result,
        hardcoded_files=hard_files,
        dependencies=deps_result,
    )

    pattern_hits = [
        {"rule": c.rule_id, "category": c.category,
         "file": c.file_path, "line": c.line_number}
        for c in regex_cands[:80]
    ]
    _maybe_run_llm(
        scan_id=scan_id,
        platform=f"source/{arc.detected_platform}",
        package=arc.detected_platform,
        version="",
        manifest_summary={"detected_platform": arc.detected_platform,
                          "markers": arc.markers},
        exported_components=[],
        permissions=[],
        pattern_hits=pattern_hits,
        candidates=regex_cands + entropy_cands,
    )


# =======================================================================
# Shared LLM stage
# =======================================================================

def _maybe_run_llm(
    *,
    scan_id: int,
    platform: str,
    package: str,
    version: str,
    manifest_summary: dict[str, Any],
    exported_components: list[dict[str, Any]],
    permissions: list[str],
    pattern_hits: list[dict[str, Any]],
    candidates: list[Candidate],
) -> None:
    if not settings.llm_enabled:
        log.info("scan %s: LLM disabled, skipping LLM stage", scan_id)
        _update(scan_id, llm_metadata={"skipped": "llm_enabled=false"})
        return

    _update(scan_id, status=ScanStatus.LLM_FILTERING)

    # Mode (partial vs full) is set at upload time and stored on the Scan.
    with Session(engine) as s:
        sc = s.get(Scan, scan_id)
        mode = sc.llm_mode if sc else LLMMode.PARTIAL
    is_full = mode == LLMMode.FULL

    regex_only = [c for c in candidates if c.rule_id != "entropy_high"]
    entropy_only = [c for c in candidates if c.rule_id == "entropy_high"]

    if is_full:
        selected = regex_only + entropy_only
    else:
        cap = settings.llm_max_candidates_for_llm
        selected = regex_only[:cap]
        if len(selected) < cap:
            selected += entropy_only[: cap - len(selected)]
    dropped = len(candidates) - len(selected)

    # Full mode can blow past the default per-scan budget. Compute the
    # minimum needed (classifier batches + headroom for structural + retries)
    # and raise the ceiling accordingly. In partial mode we keep the default.
    if is_full:
        batch = max(1, settings.llm_classifier_batch_size)
        needed = (len(selected) + batch - 1) // batch + 2  # +structural +slack
        budget = max(settings.llm_per_scan_budget_calls, needed)
    else:
        budget = settings.llm_per_scan_budget_calls

    try:
        client = LLMClient(budget_calls=budget)
    except LLMError as e:
        log.warning("scan %s: LLM client init failed: %s", scan_id, e)
        _update(scan_id, llm_metadata={"error": f"client_init: {e}"})
        return

    log.info(
        "scan %s: LLM input (mode=%s) — regex=%d entropy=%d → selected=%d "
        "dropped=%d budget=%d",
        scan_id, mode.value, len(regex_only), len(entropy_only),
        len(selected), dropped, budget,
    )

    confirmed = classify_candidates(selected, client)

    structural = analyze_structure(
        platform=platform,
        package=package or "",
        version=version or "",
        manifest_summary=manifest_summary,
        exported_components=exported_components,
        permissions=permissions,
        pattern_hits=pattern_hits,
        client=client,
    )

    llm_meta: dict[str, Any] = {
        "provider": client.provider,
        "model_id": client.model_id,
        "mode": mode.value,
        "budget_calls": budget,
        **client.usage,
        "candidates_total": len(candidates),
        "candidates_sent_to_llm": len(selected),
        "candidates_dropped": dropped,
        "structural_error": structural.get("error"),
    }
    if client.provider == "bedrock":
        llm_meta["region"] = settings.bedrock_region

    _update(
        scan_id,
        confirmed_secrets=confirmed,
        structural_findings=structural.get("findings", []),
        llm_summary=structural.get("executive_summary", ""),
        llm_metadata=llm_meta,
    )
