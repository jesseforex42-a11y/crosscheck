#!/usr/bin/env python3
"""Generate docs/demo-data.json directly from live CrossCheck CLI scan, SARIF, fuzz, and badge outputs."""
from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _resolve_crosscheck_bin() -> str:
    env_bin = os.environ.get("CROSSCHECK_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    which_bin = shutil.which("crosscheck")
    if which_bin:
        return which_bin
    tmp_dir = Path(tempfile.mkdtemp(prefix="crosscheck-demo-"))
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
OUT_PATH = ROOT / "docs" / "demo-data.json"

TARGETS = [
    {
        "id": "vulnerable_vault",
        "label": "Vulnerable Vault (BLOCK)",
        "dir": "examples/vulnerable_vault",
        "tx_hash": "YLLec5FiaM2AE69crSUlO/JTjB5KQW/m2FRLg5takMs=",
        "block_height": 1713969,
    },
    {
        "id": "hardened_vault",
        "label": "Hardened Vault (VERIFIED)",
        "dir": "examples/hardened_vault",
        "tx_hash": "tgDiIQnA+s0piiDLmv/43oFpGnAFlDsusukdXFtWHJY=",
        "block_height": 1713970,
    },
    {
        "id": "crosscheck_realm",
        "label": "CrossCheck Registry Realm (VERIFIED)",
        "dir": "realm/crosscheck",
        "tx_hash": "KurcEcrKX4F9VYMK8VW3Pf4qn5JpK4TXB7a+zXZUK2c=",
        "block_height": 1713971,
    },
]


def run_cli(args: list[str]) -> str:
    res = subprocess.run([BIN, *args], cwd=ROOT, capture_output=True, text=True)
    if res.returncode not in (0, 3):
        raise RuntimeError(f"crosscheck {' '.join(args)} failed ({res.returncode}): {res.stderr}")
    return res.stdout


def main() -> None:
    rules_raw = run_cli(["rules"]).strip().splitlines()
    rule_catalog = []
    for line in rules_raw:
        # Format: GNO-01 [CRITICAL] Title... (Category)
        parts = line.split(None, 2)
        if len(parts) >= 3:
            rid = parts[0]
            sev = parts[1].strip("[]")
            rest = parts[2]
            cat = ""
            if "(" in rest and rest.endswith(")"):
                idx = rest.rfind("(")
                cat = rest[idx + 1 : -1].strip()
                title = rest[:idx].strip()
            else:
                title = rest.strip()
            rule_catalog.append({"id": rid, "severity": sev, "title": title, "category": cat})

    profiles = {}
    for t in TARGETS:
        scan_json = json.loads(run_cli(["scan", "-format", "json", t["dir"]]))
        sarif_json = json.loads(run_cli(["scan", "-format", "sarif", t["dir"]]))
        fuzz_json = json.loads(run_cli(["fuzz", "-seed", "42", "-iters", "250", "-json", t["dir"]]))
        badge_svg = run_cli(["badge", t["dir"]]).strip()

        source_files = {}
        for fmeta in scan_json.get("files", []):
            fpath = ROOT / t["dir"] / fmeta["file"]
            if fpath.exists():
                source_files[fmeta["file"]] = fpath.read_text(encoding="utf-8")

        profiles[t["id"]] = {
            "id": t["id"],
            "label": t["label"],
            "dir": t["dir"],
            "onyx_tx_hash": t["tx_hash"],
            "onyx_block_height": t["block_height"],
            "scan": scan_json,
            "sarif": sarif_json,
            "fuzz": fuzz_json,
            "badge_svg": badge_svg,
            "sources": source_files,
        }

    payload = {
        "tool": "CrossCheck",
        "version": "0.9.0",
        "network": {
            "chain_id": "onyx-1",
            "rpc_url": "https://rpc.onyx.testnets.gno.land:443",
            "gnoweb_base": "https://onyx.testnets.gno.land",
            "registry_pkg": "gno.land/r/g19hmgm8zj0uyss4v5g98p2n9x8nu2epvldmqyp4/crosscheck",
            "deployer": "g19hmgm8zj0uyss4v5g98p2n9x8nu2epvldmqyp4",
            "deploy_tx_hash": "WADy1hCnFNQGu/CZi7GLhBdFYb9vO13MlqMUJ6u0PiY=",
            "deploy_block_height": 1713944,
        },
        "rule_catalog": rule_catalog,
        "profiles": profiles,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH} ({OUT_PATH.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
