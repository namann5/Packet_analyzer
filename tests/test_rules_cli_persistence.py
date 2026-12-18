#!/usr/bin/env python3
"""Regression test for rules CLI persistence round-trip.

Ensures CLI-written pretty JSON is readable by the CLI and by the engine.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
    )


def out_text(proc: subprocess.CompletedProcess[bytes]) -> str:
    return (proc.stdout or b"").decode("utf-8", errors="replace") + (proc.stderr or b"").decode(
        "utf-8", errors="replace"
    )


def assert_ok(proc: subprocess.CompletedProcess[bytes], ctx: str) -> None:
    if proc.returncode != 0:
        raise AssertionError(
            f"{ctx} failed rc={proc.returncode}\nSTDOUT:\n{out_text(proc)}"
        )


def main() -> int:
    if len(sys.argv) < 4:
        print("usage: test_rules_cli_persistence.py <dpi_cli> <dpi_engine> <pcap>", file=sys.stderr)
        return 2
    cli = Path(sys.argv[1]).resolve()
    engine = Path(sys.argv[2]).resolve()
    pcap = Path(sys.argv[3]).resolve()
    for p, name in [(cli, "dpi_cli"), (engine, "dpi_engine"), (pcap, "pcap")]:
        if not p.exists():
            print(f"missing {name}: {p}", file=sys.stderr)
            return 2

    tmp = Path(tempfile.mkdtemp(prefix="rules_cli_rt_"))
    try:
        store = tmp / "rules.json"
        export_path = tmp / "rules_export.json"
        out_pcap = tmp / "out.pcap"

        # add-rule x3
        cmds = [
            [str(cli), "add-rule", "--store", str(store), "--type", "app", "--value", "YouTube", "--note", "block yt"],
            [str(cli), "add-rule", "--store", str(store), "--type", "domain", "--value", "*.tiktok.com", "--note", "block tiktok"],
            [str(cli), "add-rule", "--store", str(store), "--type", "ip", "--value", "192.168.1.50", "--note", "block ip"],
        ]
        for c in cmds:
            assert_ok(run(c), " ".join(c[1:3]))
        assert_ok(run(cmds[0]), "retry identical active rule")

        # CLI-written file must be pretty/whitespace-formatted (regression guard)
        raw = store.read_text(encoding="utf-8")
        if '": ' not in raw:
            raise AssertionError(f"expected pretty JSON with ': ' spacing, got:\n{raw}")

        # list-rules must read it back
        p = run([str(cli), "list-rules", "--store", str(store)])
        assert_ok(p, "list-rules")
        out = out_text(p)
        for needle in ["YouTube", "*.tiktok.com", "192.168.1.50", "3 rule(s)"]:
            if needle not in out:
                raise AssertionError(f"list-rules missing {needle!r}\n{out}")

        # disable/enable round-trip
        assert_ok(run([str(cli), "disable", "1", "--store", str(store)]), "disable 1")
        p = run([str(cli), "list-rules", "--store", str(store)])
        assert_ok(p, "list-rules after disable")
        disabled_out = out_text(p)
        if "no       YouTube" not in disabled_out and "disabled" not in disabled_out.lower():
            raise AssertionError(f"expected disabled rule after disable\n{disabled_out}")
        assert_ok(run([str(cli), "enable", "1", "--store", str(store)]), "enable 1")

        # delete rule 2 and verify
        assert_ok(run([str(cli), "del-rule", "2", "--store", str(store)]), "del-rule 2")
        p = run([str(cli), "list-rules", "--store", str(store)])
        assert_ok(p, "list-rules after del")
        text = out_text(p)
        if "*.tiktok.com" in text:
            raise AssertionError(f"deleted rule still present\n{text}")
        if "2 rule(s)" not in text:
            raise AssertionError(f"expected 2 rules after delete\n{text}")

        # export/import
        assert_ok(run([str(cli), "export", str(export_path), "--store", str(store)]), "export")
        imported = tmp / "imported.json"
        # seed destination so import has a store file to replace
        imported.write_text('{"version":1,"rules":[]}\n', encoding="utf-8")
        assert_ok(run([str(cli), "import", str(export_path), "--store", str(imported)]), "import")
        p = run([str(cli), "list-rules", "--store", str(imported)])
        assert_ok(p, "list-rules imported")
        if "2 rule(s)" not in (out_text(p)):
            raise AssertionError(f"imported rules count mismatch\n{p.stdout}\n{p.stderr}")

        # engine must load CLI-written pretty file and apply drops
        p = run([str(engine), str(pcap), str(out_pcap), "--rules", str(store)])
        assert_ok(p, "engine --rules pretty")
        eng = out_text(p)
        if "Loaded 2 rules from" not in eng:
            raise AssertionError(f"engine did not load 2 rules\n{eng}")
        # Remaining rules: app YouTube (1 pkt in test_dpi.pcap) + ip 192.168.1.50 (5 pkts)
        # Total dropped should be 6.
        if "Dropped/Blocked:" not in eng:
            raise AssertionError(f"missing drop summary\n{eng}")
        # parse dropped count from summary line
        import re
        m = re.search(r"Dropped/Blocked:\s*(\d+)", eng)
        if not m:
            raise AssertionError(f"could not parse dropped count\n{eng}")
        dropped = int(m.group(1))
        if dropped != 6:
            raise AssertionError(f"expected 6 dropped packets (1 YouTube + 5 IP), got {dropped}\n{eng}")

        print("PASS rules_cli_persistence round-trip")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
