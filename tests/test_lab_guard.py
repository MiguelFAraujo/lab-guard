"""Unit tests for 90-day Lab Guard snapshots, Mural publication, and rollback."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from lab_guard.engine import (
    capture_change,
    connect,
    prune_expired,
    read_rollback_token,
    rollback_change,
    seal_change,
)


class LabGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.base = self.root / "change-guard"
        self.wall = self.root / "wall.md"
        self.target = self.root / "app.conf"
        self.target.write_text("PORT=8080\n", encoding="utf-8")
        self.new_file = self.root / "dropin.conf"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_capture_seal_and_rollback_restores_exact_state(self) -> None:
        cap = capture_change(
            title="Alterar porta e criar dropin",
            paths=[str(self.target), str(self.new_file)],
            base_dir=self.base,
        )
        chg_id = cap["id"]

        self.target.write_text("PORT=9090\n", encoding="utf-8")
        self.new_file.write_text("[Service]\nTimeout=10\n", encoding="utf-8")

        sealed = seal_change(chg_id, "Atualizado para 9090", base_dir=self.base, wall_path=self.wall)
        self.assertEqual(sealed["status"], "ACTIVE")
        wall_after_seal = self.wall.read_text(encoding="utf-8")
        self.assertIn(chg_id, wall_after_seal)
        self.assertIn(" BRT - [", wall_after_seal)

        change_map_md = (self.base / "change-map.md").read_text(encoding="utf-8")
        self.assertIn(" BRT`", change_map_md)

        change_map = json.loads((self.base / "change-map.json").read_text(encoding="utf-8"))
        self.assertEqual(change_map["retention_days"], 90)
        self.assertEqual(change_map["changes"][0]["status"], "ACTIVE")

        rb = rollback_change(chg_id, reason="teste", base_dir=self.base, wall_path=self.wall)
        self.assertEqual(rb["status"], "ROLLED_BACK")
        self.assertEqual(rb["mismatches"], [])
        self.assertIn(" BRT - [ROLLBACK ", self.wall.read_text(encoding="utf-8"))
        self.assertEqual(self.target.read_text(encoding="utf-8"), "PORT=8080\n")
        self.assertFalse(self.new_file.exists())

    def test_retention_keeps_under_90d_and_prunes_over_90d(self) -> None:
        tok = read_rollback_token(self.base)
        self.assertGreater(len(tok), 15)

        cap = capture_change("Recente", [str(self.target)], base_dir=self.base)
        seal_change(cap["id"], "ok", publish_wall=False, base_dir=self.base, wall_path=self.wall)
        self.assertEqual(prune_expired(self.base)["pruned_over_90d"], 0)

        expired_iso = (datetime.now(timezone.utc) - timedelta(days=91)).isoformat()
        with connect(self.base) as conn:
            conn.execute("UPDATE changes SET expires_at=? WHERE id=?", (expired_iso, cap["id"]))

        self.assertEqual(prune_expired(self.base)["pruned_over_90d"], 1)


if __name__ == "__main__":
    unittest.main()
