"""apka command-line entry point.

Subcommands:
  apka update-trackers [--dry-run]
  apka update-rules    [--pack {android,ios,niap,all}] [--dry-run]
  apka update-all      [--dry-run]
  apka cache-clear
  apka cache-stats
  apka rules-list

Wired as a console_script in pyproject.toml as `apka`.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s %(name)s %(message)s",
    )


def _emit(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _cmd_update_trackers(args) -> int:
    from app.updaters import trackers_updater
    try:
        out = trackers_updater.update(dry_run=args.dry_run)
    except RuntimeError as e:
        print(f"[error] {e}", file=sys.stderr)
        return 2
    _emit(out)
    return 0


def _cmd_update_rules(args) -> int:
    from app.updaters import sast_updater
    try:
        out = sast_updater.update(args.pack, dry_run=args.dry_run)
    except (RuntimeError, ValueError) as e:
        print(f"[error] {e}", file=sys.stderr)
        return 2
    _emit(out)
    return 0 if not out.get("failed") else 1


def _cmd_update_all(args) -> int:
    rc1 = _cmd_update_trackers(args)
    rc2 = _cmd_update_rules(argparse.Namespace(pack="all", dry_run=args.dry_run))
    return rc1 or rc2


def _cmd_cache_clear(args) -> int:
    from app.config import settings
    cache_dir: Path = settings.data_dir / "bedrock_cache"
    if not cache_dir.is_dir():
        _emit({"removed": 0, "dir": str(cache_dir)})
        return 0
    removed = 0
    for f in cache_dir.glob("*.json"):
        try:
            f.unlink()
            removed += 1
        except OSError as e:
            print(f"[warn] could not remove {f}: {e}", file=sys.stderr)
    _emit({"removed": removed, "dir": str(cache_dir)})
    return 0


def _cmd_cache_stats(args) -> int:
    from app.config import settings
    cache_dir: Path = settings.data_dir / "bedrock_cache"
    files = list(cache_dir.glob("*.json")) if cache_dir.is_dir() else []
    total = 0
    for f in files:
        try:
            total += f.stat().st_size
        except OSError:
            continue
    _emit({"entries": len(files), "bytes": total, "dir": str(cache_dir)})
    return 0


def _cmd_rules_list(args) -> int:
    sast_dir = Path(__file__).resolve().parent / "signatures" / "sast"
    out = []
    for p in sorted(sast_dir.glob("*.yaml")):
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        out.append({"name": p.name, "bytes": size})
    _emit({"dir": str(sast_dir), "files": out})
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="apka", description="apka maintenance CLI")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    pt = sub.add_parser("update-trackers",
                        help="Refresh trackers DB from Exodus Privacy")
    pt.add_argument("--dry-run", action="store_true")
    pt.set_defaults(func=_cmd_update_trackers)

    pr = sub.add_parser("update-rules",
                        help="Refresh SAST rule packs from upstream (default: MobSF GPL-3.0)")
    pr.add_argument("--pack", choices=["android", "ios", "niap", "all"], default="all")
    pr.add_argument("--dry-run", action="store_true")
    pr.set_defaults(func=_cmd_update_rules)

    pa = sub.add_parser("update-all", help="update-trackers + update-rules")
    pa.add_argument("--dry-run", action="store_true")
    pa.set_defaults(func=_cmd_update_all)

    cc = sub.add_parser("cache-clear", help="Remove all Bedrock response cache files")
    cc.set_defaults(func=_cmd_cache_clear)

    cs = sub.add_parser("cache-stats", help="Show Bedrock cache size")
    cs.set_defaults(func=_cmd_cache_stats)

    rl = sub.add_parser("rules-list", help="List SAST rule files currently on disk")
    rl.set_defaults(func=_cmd_rules_list)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.verbose)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
