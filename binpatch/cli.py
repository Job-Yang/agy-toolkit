"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .macho import MachOError
from .patch import PatchError, inspect, patch, report_dict, write_report
from .strategies import StrategyError
from .verify import run as run_verify


def _load_profile(path: Path, require_strategy: bool = True) -> dict:
    try:
        profile = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"cannot read profile {path}: {exc}")
    if require_strategy and "strategy" not in profile:
        raise SystemExit(f"profile {path} has no 'strategy'")
    return profile


def cmd_inspect(args) -> int:
    profile = _load_profile(args.profile)
    finding = inspect(args.source, profile)
    print(json.dumps(report_dict(finding), indent=2, ensure_ascii=False))
    return 0 if finding.status in ("needs_patch", "already_applied") else 1


def cmd_patch(args) -> int:
    profile = _load_profile(args.profile)
    report = patch(args.source, args.output, profile)
    if args.report:
        write_report(report, args.report)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def cmd_verify(args) -> int:
    # A verify-only profile does not need a patch strategy.
    profile = _load_profile(args.profile, require_strategy=False)
    results = run_verify(args.binary, profile, verbose=args.verbose)
    failed = 0
    for r in results:
        print(f"[{'PASS' if r.ok else 'FAIL'}] {r.id}: {r.detail}")
        failed += 0 if r.ok else 1
    print(f"=== {len(results) - failed}/{len(results)} passed ===")
    return 0 if failed == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="binpatch", description=__doc__)
    p.add_argument("--version", action="version", version=f"binpatch {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    i = sub.add_parser("inspect", help="report what would change (writes nothing)")
    i.add_argument("--profile", type=Path, required=True)
    i.add_argument("--source", type=Path, required=True)
    i.set_defaults(func=cmd_inspect)

    a = sub.add_parser("patch", help="produce a patched, re-signed copy")
    a.add_argument("--profile", type=Path, required=True)
    a.add_argument("--source", type=Path, required=True)
    a.add_argument("--output", type=Path, required=True)
    a.add_argument("--report", type=Path)
    a.set_defaults(func=cmd_patch)

    v = sub.add_parser("verify", help="run the profile's acceptance checks")
    v.add_argument("--profile", type=Path, required=True)
    v.add_argument("--binary", type=Path, required=True)
    v.add_argument("--verbose", action="store_true")
    v.set_defaults(func=cmd_verify)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (PatchError, ValueError, OSError) as exc:
        # ValueError covers MachOError, GoSymbolError and StrategyError: every
        # rejection path in the engine is one of them. A traceback here would
        # mean an unhandled bug, not a bad input.
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
