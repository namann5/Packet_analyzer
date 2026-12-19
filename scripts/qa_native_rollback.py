"""Rehearse switching native installs against an isolated persistent rule store."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def verify(old, new, capture):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store = root / "rules.json"
        def cli(folder, *args):
            return subprocess.check_output([folder/"dpi_cli.exe", *args, "--store", store],
                                           cwd=root, timeout=15)
        cli(old, "add-rule", "--type", "app", "--value", "YouTube")
        for stage, folder in (("baseline", old), ("upgrade", new), ("rollback", old)):
            if stage == "upgrade":
                cli(folder, "add-rule", "--type", "ip", "--value", "192.0.2.199")
                upgraded_store = store.read_bytes()
            listing = cli(folder, "list-rules")
            assert b"YouTube" in listing
            if stage != "baseline":
                assert b"192.0.2.199" in listing and store.read_bytes() == upgraded_store
            engine = folder / "dpi_engine.exe"
            report = subprocess.check_output([engine, capture, root/"out.pcap", "--rules", store],
                                             cwd=root, timeout=30)
            assert b"Processing complete!" in report and b"Applied " in report
            print(json.dumps(dict(stage=stage, engine_sha256=hashlib.sha256(engine.read_bytes()).hexdigest(),
                                  store_sha256=hashlib.sha256(store.read_bytes()).hexdigest())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("old", "new", "capture"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    verify(args.old.resolve(), args.new.resolve(), args.capture.resolve())
