"""Core SQLite 90-day change ledger, snapshotter, Mural publisher, and rollback engine."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
import shutil
import sqlite3
import subprocess
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

TZ_BRT = timezone(timedelta(hours=-3))
from pathlib import Path
from typing import Any, Iterator

DEFAULT_BASE_DIR = Path("/mnt/storage/lab/change-guard")
DEFAULT_WALL_PATH = Path("/mnt/storage/lab/office/wall.md")
RETENTION_DAYS = 90

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS changes (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'system',
    risk TEXT NOT NULL DEFAULT 'low',
    actor TEXT NOT NULL DEFAULT 'agent',
    summary TEXT NOT NULL DEFAULT '',
    affected_paths_json TEXT NOT NULL,
    sha256_before_json TEXT NOT NULL,
    sha256_after_json TEXT NOT NULL DEFAULT '{}',
    snapshot_dir TEXT NOT NULL,
    rollback_cmd TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING_SEAL',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    rolled_back_at TEXT,
    rollback_reason TEXT
);

CREATE TABLE IF NOT EXISTS audit_trail (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    change_id TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def utc_now() -> datetime:
    """Return current UTC datetime."""
    return datetime.now(timezone.utc)


def sha256_file(path: Path) -> str:
    """Return SHA-256 hex digest of a file, or '__ABSENT__' / '__DIR__'."""
    if not path.exists():
        return "__ABSENT__"
    if path.is_dir():
        return "__DIR__"
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_secure_store(base_dir: Path = DEFAULT_BASE_DIR) -> Path:
    """Create base change-guard store with 0700 permissions and 0600 rollback token."""
    base_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(base_dir, 0o700)
    (base_dir / "snapshots").mkdir(parents=True, exist_ok=True)
    os.chmod(base_dir / "snapshots", 0o700)

    token_file = base_dir / ".rollback_token"
    if not token_file.exists():
        token_file.write_text(secrets.token_urlsafe(24) + "\n", encoding="utf-8")
        os.chmod(token_file, 0o600)
    return token_file


def read_rollback_token(base_dir: Path = DEFAULT_BASE_DIR) -> str:
    """Read (or create) the rollback authorization token."""
    token_file = ensure_secure_store(base_dir)
    return token_file.read_text(encoding="utf-8").strip()


@contextmanager
def connect(base_dir: Path = DEFAULT_BASE_DIR) -> Iterator[sqlite3.Connection]:
    """Open SQLite ledger with WAL mode and 0600 file permissions."""
    ensure_secure_store(base_dir)
    db_path = base_dir / "ledger.db"
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.executescript(SCHEMA_SQL)
    if db_path.exists():
        os.chmod(db_path, 0o600)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _copy_to_snapshot(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dest, dirs_exist_ok=True)
    else:
        shutil.copy2(src, dest)


def _restore_from_snapshot(snap: Path, target: Path) -> None:
    if snap.exists():
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if snap.is_dir():
                shutil.copytree(snap, target, dirs_exist_ok=True)
            else:
                shutil.copy2(snap, target)
        except PermissionError:
            subprocess.run(["sudo", "mkdir", "-p", str(target.parent)], check=True)
            subprocess.run(["sudo", "cp", "-a", str(snap), str(target)], check=True)
    else:
        if target.exists():
            try:
                if target.is_dir():
                    shutil.rmtree(target)
                else:
                    target.unlink()
            except PermissionError:
                subprocess.run(["sudo", "rm", "-rf", str(target)], check=True)


def _write_change_map(conn: sqlite3.Connection, base_dir: Path) -> None:
    rows = conn.execute(
        """
        SELECT id, title, category, risk, actor, summary, affected_paths_json,
               sha256_before_json, sha256_after_json, rollback_cmd, status,
               created_at, expires_at, rolled_back_at, rollback_reason
        FROM changes
        ORDER BY created_at DESC
        LIMIT 300
        """
    ).fetchall()

    items = []
    md_lines = [
        "# Mapa & Rastreio de Alterações (Retenção: 90 Dias)",
        "",
        f"Atualizado em: `{utc_now().astimezone(TZ_BRT).strftime('%d/%m/%Y %H:%M BRT')}`",
        "",
        "| ID | Status | Risco | Título | Retenção até |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        item = dict(r)
        item["affected_paths"] = json.loads(item.pop("affected_paths_json"))
        item["sha256_before"] = json.loads(item.pop("sha256_before_json"))
        item["sha256_after"] = json.loads(item.pop("sha256_after_json"))
        items.append(item)
        md_lines.append(
            f"| `{item['id']}` | `{item['status']}` | `{item['risk']}` | {item['title']} | `{item['expires_at'][:10]}` |"
        )

    tmp_json = base_dir / ".change-map.json.tmp"
    tmp_json.write_text(json.dumps({"retention_days": RETENTION_DAYS, "changes": items}, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp_json, base_dir / "change-map.json")

    tmp_md = base_dir / ".change-map.md.tmp"
    tmp_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    os.replace(tmp_md, base_dir / "change-map.md")


def prepend_wall_entry(wall_path: Path, entry_md: str) -> bool:
    """Prepend an entry safely at the top of /mnt/storage/lab/office/wall.md."""
    wall_path.parent.mkdir(parents=True, exist_ok=True)
    existing = wall_path.read_text(encoding="utf-8", errors="replace") if wall_path.exists() else ""
    new_content = entry_md.rstrip() + "\n\n---\n\n" + existing.lstrip()
    tmp = wall_path.with_name(f".{wall_path.name}.tmp")
    tmp.write_text(new_content, encoding="utf-8")
    os.replace(tmp, wall_path)
    return True


def capture_change(
    title: str,
    paths: list[str],
    category: str = "system",
    risk: str = "low",
    actor: str = "antigravity",
    rollback_cmd: str = "",
    base_dir: Path = DEFAULT_BASE_DIR,
) -> dict[str, Any]:
    """Snapshot target files before editing and open a 90-day tracked change record."""
    now = utc_now()
    expires = now + timedelta(days=RETENTION_DAYS)
    chg_id = f"CHG-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    snap_dir = base_dir / "snapshots" / chg_id
    snap_dir.mkdir(parents=True, exist_ok=True)

    resolved_paths = [str(Path(p).resolve()) for p in paths]
    before_hashes: dict[str, str] = {}
    for idx, p_str in enumerate(resolved_paths):
        p = Path(p_str)
        before_hashes[p_str] = sha256_file(p)
        if p.exists():
            rel_snap = snap_dir / "files" / f"{idx}_{p.name}"
            _copy_to_snapshot(p, rel_snap)

    manifest = {
        "id": chg_id,
        "paths": [{"index": i, "path": p_str, "before_sha256": before_hashes[p_str]} for i, p_str in enumerate(resolved_paths)],
        "rollback_cmd": rollback_cmd,
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    with connect(base_dir) as conn:
        conn.execute(
            """
            INSERT INTO changes (
                id, title, category, risk, actor, summary,
                affected_paths_json, sha256_before_json, snapshot_dir,
                rollback_cmd, status, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, 'PENDING_SEAL', ?, ?)
            """,
            (
                chg_id,
                title,
                category,
                risk,
                actor,
                json.dumps(resolved_paths, ensure_ascii=False),
                json.dumps(before_hashes, ensure_ascii=False),
                str(snap_dir),
                rollback_cmd,
                now.isoformat(),
                expires.isoformat(),
            ),
        )
        conn.execute(
            "INSERT INTO audit_trail (change_id, action, detail, created_at) VALUES (?, 'CAPTURE', ?, ?)",
            (chg_id, f"Captured {len(resolved_paths)} path(s)", now.isoformat()),
        )
        _write_change_map(conn, base_dir)

    return {"id": chg_id, "snapshot_dir": str(snap_dir), "sha256_before": before_hashes}


def seal_change(
    chg_id: str,
    summary: str,
    rollback_cmd: str | None = None,
    publish_wall: bool = True,
    base_dir: Path = DEFAULT_BASE_DIR,
    wall_path: Path = DEFAULT_WALL_PATH,
) -> dict[str, Any]:
    """Finalize change with post-hashes, executable rollback.sh, and Mural publication."""
    now = utc_now()
    with connect(base_dir) as conn:
        row = conn.execute("SELECT * FROM changes WHERE id=?", (chg_id,)).fetchone()
        if not row:
            raise SystemExit(f"Alteração não encontrada: {chg_id}")
        paths: list[str] = json.loads(row["affected_paths_json"])
        after_hashes = {p: sha256_file(Path(p)) for p in paths}
        cmd = rollback_cmd if rollback_cmd is not None else row["rollback_cmd"]

        snap_dir = Path(row["snapshot_dir"])
        rb_script = snap_dir / "rollback.sh"
        rb_lines = [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            f"exec {shlex.quote('lab-guard')} rollback --id {shlex.quote(chg_id)} --reason 'manual-script'",
        ]
        rb_script.write_text("\n".join(rb_lines) + "\n", encoding="utf-8")
        os.chmod(rb_script, 0o700)

        conn.execute(
            """
            UPDATE changes
            SET summary=?, sha256_after_json=?, rollback_cmd=?, status='ACTIVE'
            WHERE id=?
            """,
            (summary, json.dumps(after_hashes, ensure_ascii=False), cmd, chg_id),
        )
        conn.execute(
            "INSERT INTO audit_trail (change_id, action, detail, created_at) VALUES (?, 'SEAL', ?, ?)",
            (chg_id, summary, now.isoformat()),
        )
        _write_change_map(conn, base_dir)

    if publish_wall:
        entry = (
            f"## {now.astimezone(TZ_BRT).strftime('%d/%m/%Y %H:%M BRT')} - [{chg_id}] {row['title']}\n"
            f"Status: `ACTIVE` | Risco: `{row['risk']}` | Retenção: 90 dias (até `{row['expires_at'][:10]}`)\n"
            f"Resumo: {summary}\n"
            f"Arquivos: {', '.join(paths)}\n"
            f"Mural & Botão Rollback: http://100.104.13.42:8288/mural (ou `lab-guard rollback --id {chg_id}`)"
        )
        prepend_wall_entry(wall_path, entry)

    return {"id": chg_id, "status": "ACTIVE", "sha256_after": after_hashes}


def rollback_change(
    chg_id: str,
    reason: str = "operator-requested",
    publish_wall: bool = True,
    base_dir: Path = DEFAULT_BASE_DIR,
    wall_path: Path = DEFAULT_WALL_PATH,
) -> dict[str, Any]:
    """Restore exact pre-change snapshots, run optional rollback command, and verify SHA-256."""
    now = utc_now()
    with connect(base_dir) as conn:
        row = conn.execute("SELECT * FROM changes WHERE id=?", (chg_id,)).fetchone()
        if not row:
            raise SystemExit(f"Alteração não encontrada: {chg_id}")
        if row["status"] == "ROLLED_BACK":
            return {"id": chg_id, "status": "ROLLED_BACK", "already_reverted": True}

        snap_dir = Path(row["snapshot_dir"])
        manifest = json.loads((snap_dir / "manifest.json").read_text(encoding="utf-8"))
        before_hashes = json.loads(row["sha256_before_json"])

        for item in manifest["paths"]:
            target = Path(item["path"])
            snap_file = snap_dir / "files" / f"{item['index']}_{target.name}"
            _restore_from_snapshot(snap_file, target)

        cmd = (row["rollback_cmd"] or "").strip()
        if cmd:
            subprocess.run(["bash", "-lc", cmd], check=True)

        restored_hashes = {item["path"]: sha256_file(Path(item["path"])) for item in manifest["paths"]}
        mismatches = [p for p, exp in before_hashes.items() if restored_hashes.get(p) != exp]

        conn.execute(
            "UPDATE changes SET status='ROLLED_BACK', rolled_back_at=?, rollback_reason=? WHERE id=?",
            (now.isoformat(), reason, chg_id),
        )
        conn.execute(
            "INSERT INTO audit_trail (change_id, action, detail, created_at) VALUES (?, 'ROLLBACK', ?, ?)",
            (chg_id, f"reason={reason}; mismatches={mismatches}", now.isoformat()),
        )
        _write_change_map(conn, base_dir)

    if publish_wall:
        entry = (
            f"## {now.astimezone(TZ_BRT).strftime('%d/%m/%Y %H:%M BRT')} - [ROLLBACK {chg_id}] {row['title']}\n"
            f"Motivo: {reason} | Integridade SHA-256: {'OK' if not mismatches else mismatches}"
        )
        prepend_wall_entry(wall_path, entry)

    return {"id": chg_id, "status": "ROLLED_BACK", "mismatches": mismatches}


def prune_expired(base_dir: Path = DEFAULT_BASE_DIR) -> dict[str, int]:
    """Delete only records and snapshots strictly older than 90 days."""
    now_iso = utc_now().isoformat()
    removed = 0
    with connect(base_dir) as conn:
        rows = conn.execute("SELECT id, snapshot_dir FROM changes WHERE expires_at < ?", (now_iso,)).fetchall()
        for r in rows:
            snap = Path(r["snapshot_dir"])
            if snap.exists():
                shutil.rmtree(snap, ignore_errors=True)
            conn.execute("DELETE FROM audit_trail WHERE change_id=?", (r["id"],))
            conn.execute("DELETE FROM changes WHERE id=?", (r["id"],))
            removed += 1
        _write_change_map(conn, base_dir)
    return {"pruned_over_90d": removed}
