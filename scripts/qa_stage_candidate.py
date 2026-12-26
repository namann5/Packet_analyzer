"""Package a Windows QA candidate from an installed engine and the current dashboard."""
import argparse
import hashlib
from pathlib import Path
import zipfile


def stage(binaries, output):
    root = Path(__file__).resolve().parents[1]
    files = {name: root/name for name in (
        "LICENSE", "README.md", "ai_agent.py", "db/schema.sql", "data/vpn_ranges.json",
        "data/urlhaus_sample.txt", "dashboard/__init__.py", "dashboard/requirements.txt",
        "dashboard/pdf_report.py", "dashboard/db_manager.py", "dashboard/server.py", "dashboard/simulate_feed.py",
        "dashboard/static/index.html", "dashboard/static/app.js")}
    for name in ("dpi_engine.exe", "dpi_cli.exe"):
        files["bin/"+name] = binaries/name
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, path in files.items():
            archive.write(path, name)
    print(hashlib.sha256(output.read_bytes()).hexdigest(), output)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.binaries, args.output)
