"""CLI entrypoint for Lab Guard (90-day change map, snapshots & rollback)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import (
    DEFAULT_BASE_DIR,
    DEFAULT_WALL_PATH,
    capture_change,
    connect,
    prune_expired,
    read_rollback_token,
    rollback_change,
    seal_change,
)


def cmd_capture(args: argparse.Namespace) -> int:
    res = capture_change(
        title=args.title,
        paths=args.paths,
        category=args.category,
        risk=args.risk,
        actor=args.actor,
        rollback_cmd=args.rollback_cmd,
        base_dir=Path(args.base_dir),
    )
    print(json.dumps(res, ensure_ascii=False))
    return 0


def cmd_seal(args: argparse.Namespace) -> int:
    res = seal_change(
        chg_id=args.id,
        summary=args.summary,
        rollback_cmd=args.rollback_cmd,
        publish_wall=not args.no_wall,
        base_dir=Path(args.base_dir),
        wall_path=Path(args.wall),
    )
    print(json.dumps(res, ensure_ascii=False))
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    res = rollback_change(
        chg_id=args.id,
        reason=args.reason,
        publish_wall=not args.no_wall,
        base_dir=Path(args.base_dir),
        wall_path=Path(args.wall),
    )
    print(json.dumps(res, ensure_ascii=False))
    return 0 if not res.get("mismatches") else 1


def cmd_list(args: argparse.Namespace) -> int:
    with connect(Path(args.base_dir)) as conn:
        rows = conn.execute(
            "SELECT id, status, risk, category, title, created_at, expires_at FROM changes ORDER BY created_at DESC LIMIT ?",
            (args.limit,),
        ).fetchall()
    print(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2))
    return 0


def cmd_prune(args: argparse.Namespace) -> int:
    print(json.dumps(prune_expired(Path(args.base_dir)), ensure_ascii=False))
    return 0


def cmd_token(args: argparse.Namespace) -> int:
    print(read_rollback_token(Path(args.base_dir)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="lab-guard", description="90-Day Change Map & Rollback Guard")
    p.add_argument("--base-dir", default=str(DEFAULT_BASE_DIR))
    p.add_argument("--wall", default=str(DEFAULT_WALL_PATH))
    sub = p.add_subparsers(dest="cmd", required=True)

    s_cap = sub.add_parser("capture", help="Snapshot paths before modifying")
    s_cap.add_argument("--title", required=True)
    s_cap.add_argument("--paths", nargs="+", required=True)
    s_cap.add_argument("--category", default="system")
    s_cap.add_argument("--risk", default="low")
    s_cap.add_argument("--actor", default="antigravity")
    s_cap.add_argument("--rollback-cmd", default="")
    s_cap.set_defaults(func=cmd_capture)

    s_seal = sub.add_parser("seal", help="Seal change with SHA-256 and publish to Mural")
    s_seal.add_argument("--id", required=True)
    s_seal.add_argument("--summary", required=True)
    s_seal.add_argument("--rollback-cmd", default=None)
    s_seal.add_argument("--no-wall", action="store_true")
    s_seal.set_defaults(func=cmd_seal)

    s_rb = sub.add_parser("rollback", help="Revert a tracked change and verify SHA-256")
    s_rb.add_argument("--id", required=True)
    s_rb.add_argument("--reason", default="operator-requested")
    s_rb.add_argument("--no-wall", action="store_true")
    s_rb.set_defaults(func=cmd_rollback)

    s_ls = sub.add_parser("list", help="List tracked 90-day changes")
    s_ls.add_argument("--limit", type=int, default=50)
    s_ls.set_defaults(func=cmd_list)

    s_pr = sub.add_parser("prune", help="Prune expired (>90 days) entries")
    s_pr.set_defaults(func=cmd_prune)

    s_tok = sub.add_parser("token", help="Print local rollback token (0600)")
    s_tok.set_defaults(func=cmd_token)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
