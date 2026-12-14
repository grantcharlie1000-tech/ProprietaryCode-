"""AgentVault CLI — strictly two user-facing commands: `protect` and `restore`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .errors import AgentVaultError
from .obfuscate import engine


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _cmd_protect(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    res = engine.protect(
        root,
        out=Path(args.out).resolve() if args.out else None,
        home=Path(args.home).resolve() if args.home else None,
        test_cmd=args.test_cmd,
        skip_tests=args.no_test,
        bench_cmd=args.bench_cmd,
        perf_tolerance=args.perf_tolerance,
        bench_runs=args.bench_runs,
        include=args.include,
        exclude=args.exclude,
        languages=tuple(x.strip() for x in args.languages.split(",") if x.strip()),
        level=args.level,
        seed=args.seed,
        allow_dirty=args.allow_dirty,
        dry_run=args.dry_run,
    )
    if args.json or args.dry_run:
        print(json.dumps(res, indent=2, default=str))
    else:
        print(engine.format_protect_brief(res))
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    rep = engine.restore(
        root,
        to=Path(args.to).resolve() if args.to else None,
        home=Path(args.home).resolve() if args.home else None,
        force_snapshot=args.force_snapshot,
    )
    if args.json:
        print(json.dumps(rep, indent=2, default=str))
    else:
        lines = [
            f"Restored run {rep['run_id']} -> {rep['target']}",
            f"  byte-exact files  : {len(rep['exact'])}",
            f"  edited files kept : {len(rep['deobfuscated'])} (de-obfuscated)",
            f"  labyrinth removed : {len(rep['removed_labyrinth'])} file(s)",
        ]
        for c in rep["conflicts"]:
            lines.append(f"  ! note: {c}")
        print("\n".join(lines))
    return 8 if rep["conflicts"] else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agentvault",
        description=(
            "Transform a codebase into an unreadable maze while keeping a comprehensive "
            "private Master Map outside Git for your AI coding agents."
        ),
    )
    p.add_argument("--version", action="version", version=f"agentvault {__version__}")
    p.add_argument("--home", help="private vault directory outside Git (default: OS app data or $AGENTVAULT_HOME)")
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--home", default=argparse.SUPPRESS, help="private vault directory outside Git (default: OS app data or $AGENTVAULT_HOME)")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="machine-readable JSON output")

    sp = sub.add_parser(
        "protect",
        help="obfuscate a codebase into a verified maze and generate its private Master Map",
        description=(
            "Transform a codebase with aggressive identifier obfuscation, AST rewrites, "
            "control-flow flattening, architectural sharding, and comment stripping — verified "
            "against tests and benchmarks — while generating a private MASTER.md outside Git."
        ),
        parents=[common],
    )
    sp.add_argument("path", nargs="?", default=".", help="project directory (default: current directory)")
    sp.add_argument("--out", help="write obfuscated copy to DIR instead of transforming in-place")
    sp.add_argument("--test-cmd", help="test command to verify behaviour before & after (auto-detected if omitted)")
    sp.add_argument("--no-test", action="store_true", help="skip automatic test execution")
    sp.add_argument("--bench-cmd", help="benchmark command to verify zero runtime performance regression")
    sp.add_argument("--perf-tolerance", type=float, default=0.15, help="max allowed runtime overhead ratio (default: 0.15)")
    sp.add_argument("--bench-runs", type=int, default=3, help="benchmark repetitions for median timing (default: 3)")
    sp.add_argument("--include", nargs="*", help="glob(s) to include")
    sp.add_argument("--exclude", nargs="*", help="glob(s) to exclude")
    sp.add_argument("--languages", default="python,javascript", help="comma list: python,javascript (default: both)")
    sp.add_argument("--level", choices=("standard", "aggressive"), default="aggressive", help="obfuscation intensity (default: aggressive)")
    sp.add_argument("--seed", type=int, help="deterministic seed for reproducible obfuscation")
    sp.add_argument("--allow-dirty", action="store_true", help="allow in-place protection with uncommitted git changes")
    sp.add_argument("--dry-run", action="store_true", help="preview what will be transformed without writing files")
    sp.set_defaults(fn=_cmd_protect)

    sr = sub.add_parser(
        "restore",
        help="restore clean, readable source code from a protected project",
        description=(
            "Restore canonical source code: unmodified files are restored byte-for-byte from "
            "private snapshots and labyrinth shards are removed; files edited after protection "
            "preserve their edits with identifiers de-obfuscated."
        ),
        parents=[common],
    )
    sr.add_argument("path", nargs="?", default=".", help="protected project directory (default: current directory)")
    sr.add_argument("--to", help="restore into a different directory")
    sr.add_argument("--force-snapshot", action="store_true", help="discard post-protection edits and restore exact snapshots")
    sr.set_defaults(fn=_cmd_restore)

    return p


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except AgentVaultError as exc:
        print(f"agentvault: {exc}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("agentvault: interrupted", file=sys.stderr)
        return 130
