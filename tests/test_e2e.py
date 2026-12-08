#!/usr/bin/env python3
"""End-to-end verification tests for CrossCheck CLI, examples, and web explorer artifacts."""
from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _resolve_crosscheck_bin() -> str:
    env_bin = os.environ.get("CROSSCHECK_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    which_bin = shutil.which("crosscheck")
    if which_bin:
        return which_bin
    tmp_dir = Path(tempfile.mkdtemp(prefix="crosscheck-e2e-"))
    atexit.register(shutil.rmtree, tmp_dir, True)
    built = tmp_dir / "crosscheck"
    subprocess.run(
        ["go", "build", "-o", str(built), "./cmd/crosscheck"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return str(built)


BIN = _resolve_crosscheck_bin()


class CrossCheckE2ETest(unittest.TestCase):
    def test_scan_vulnerable_vault_blocks(self) -> None:
        res = subprocess.run(
            [BIN, "scan", "-format", "json", "examples/vulnerable_vault"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        rep = json.loads(res.stdout)
        self.assertEqual(rep["verdict"], "BLOCK")
        self.assertEqual(rep["score"], 0)
        self.assertGreaterEqual(rep["summary"]["critical"], 1)
        rule_ids = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(rule_ids, {f"GNO-0{i}" for i in range(1, 9)})

    def test_scan_hardened_vault_verified(self) -> None:
        res = subprocess.run(
            [BIN, "scan", "-format", "json", "examples/hardened_vault"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        rep = json.loads(res.stdout)
        self.assertEqual(rep["verdict"], "VERIFIED")
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["summary"]["total"], 0)

    def test_fuzz_vulnerable_vs_hardened(self) -> None:
        vuln = subprocess.run(
            [BIN, "fuzz", "-seed", "42", "-iters", "250", "-json", "examples/vulnerable_vault"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        v_rep = json.loads(vuln.stdout)
        self.assertFalse(v_rep["passed"])
        self.assertGreaterEqual(len(v_rep["failures"]), 5)

        hard = subprocess.run(
            [BIN, "fuzz", "-seed", "42", "-iters", "250", "-json", "examples/hardened_vault"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        h_rep = json.loads(hard.stdout)
        self.assertTrue(h_rep["passed"])
        self.assertFalse(h_rep.get("failures"))

    def test_docs_demo_data_matches_cli(self) -> None:
        demo_path = ROOT / "docs" / "demo-data.json"
        self.assertTrue(demo_path.exists(), "docs/demo-data.json missing")
        data = json.loads(demo_path.read_text(encoding="utf-8"))
        self.assertEqual(data["network"]["chain_id"], "onyx-1")
        self.assertIn("vulnerable_vault", data["profiles"])
        self.assertIn("hardened_vault", data["profiles"])
        self.assertIn("crosscheck_realm", data["profiles"])
        self.assertEqual(data["profiles"]["vulnerable_vault"]["scan"]["verdict"], "BLOCK")
        self.assertEqual(data["profiles"]["hardened_vault"]["scan"]["verdict"], "VERIFIED")
        self.assertEqual(data["profiles"]["crosscheck_realm"]["scan"]["verdict"], "VERIFIED")


if __name__ == "__main__":
    unittest.main()
