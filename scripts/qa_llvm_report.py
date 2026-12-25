"""Merge LLVM profiles and report project production source lines and branches."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "profiles", "llvm_bin"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    profiles = sorted(args.profiles.glob("*.profraw"))
    if not profiles:
        raise RuntimeError("No LLVM runtime profiles found")
    # Input files can exceed the Windows process command-line limit.
    manifest = args.profiles/"manifest.txt"
    manifest.write_text("".join(str(p.resolve()) + "\n" for p in profiles), encoding="utf-8")
    merged = args.profiles/"native.profdata"
    subprocess.run([args.llvm_bin/"llvm-profdata.exe", "merge", "-sparse",
                    "-f", manifest, "-o", merged], check=True)
    command = [args.llvm_bin/"llvm-cov.exe", "export", "-summary-only",
               "-instr-profile", merged, args.build/"dpi_engine.exe"]
    for binary in ("dpi_cli", "packet_analyzer", "test_track_b"):
        command.extend(["-object", args.build/(binary+".exe")])
    result = subprocess.run(command, capture_output=True, check=True)
    diagnostics = result.stderr.decode(errors="replace")
    if diagnostics:
        print(diagnostics, file=sys.stderr)
    if "mismatched data" in diagnostics:
        raise RuntimeError("Ambiguous multi-binary profiles. Use a clean per-translation-unit gcov build.")
    data = json.loads(result.stdout)
    root = Path(__file__).resolve().parents[1]
    files = {}
    for row in data["data"][0]["files"]:
        source = Path(row["filename"]).resolve()
        if source.parent in (root/"src", root/"include") and source.name != "test_track_b.cpp":
            files[source.relative_to(root).as_posix()] = row["summary"]
    if "src/dpi_engine.cpp" not in files:
        raise ValueError("Missing engine source mapping")
    totals = {metric: {key: sum(f[metric][key] for f in files.values())
                       for key in ("count", "covered")} for metric in ("lines", "branches")}
    print(json.dumps(dict(totals=totals, files=files), indent=2))


if __name__ == "__main__":
    main()
