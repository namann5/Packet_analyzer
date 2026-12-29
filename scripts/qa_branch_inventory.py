"""Index all zero-count gcovr edges. Only throw is authoritative, other tags aid triage."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

HINTS = {
    "allocation": r"\b(new|malloc|realloc|reserve|resize|bad_alloc|make_unique|make_shared|push_back|emplace)\b",
    "concurrency": r"thread|atomic|lock|queue|notify|join|running_|wait|mutex",
    "error": r"error|fail|invalid|throw|catch|reject|return (false|nullptr|-1)|!= SQLITE_OK",
    "platform": r"WIN32|WSA|SOCKET|errno|_MSC_VER|__linux__|__APPLE__|PortableNet",
}


def inventory(report):
    files = {}
    totals = Counter()
    for unit in report["files"]:
        path = unit["file"].replace("\\", "/")
        lines = Path(path).read_text(encoding="utf8").splitlines()
        names = {f["name"]: f.get("demangled_name", f["name"]) for f in unit["functions"]}
        platform = set()
        stack = []
        for n, source in enumerate(lines, 1):
            if re.match(r"\s*#\s*if", source):
                stack.append(bool(re.search(HINTS["platform"], source)))
            elif re.match(r"\s*#\s*endif", source) and stack:
                stack.pop()
            if any(stack):
                platform.add(n)
        for line in unit["lines"]:
            n = line["line_number"]
            name = names.get(line.get("function_name"), line.get("function_name") or "<unknown>")
            source = lines[n-1] if 0 < n <= len(lines) else ""
            tags = {k for k, pattern in HINTS.items() if re.search(pattern, source, re.I)}
            if n in platform:
                tags.add("platform")
            branches = line["branches"]
            calls = {b["source_block_id"] for b in branches if b["throw"] and b.get("source_block_id") is not None}
            for i, branch in enumerate(branches):
                totals["branches"] += 1
                if branch["count"]:
                    totals["covered"] += 1
                    continue
                if branch["throw"]:
                    kind = "exception"
                elif branch.get("source_block_id") in calls or not re.search(
                        r"\b(if|while|for|switch|case|return)\b|&&|\|\||\?", source):
                    kind = "possible_compiler_generated"
                else:
                    kind = "conditional"
                totals[kind] += 1
                group = files.setdefault(path, {}).setdefault(name, {}).setdefault(kind, [])
                group.append([n, i, branch.get("source_block_id"), branch.get("destination_block_id"),
                              branch.get("fallthrough"), sorted(tags)])
    return dict(totals=totals, columns=["line", "index", "from", "to", "fallthrough", "hints"],
                files=files)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = inventory(json.loads(args.report.read_bytes()))
    print(result["totals"])
    args.output.write_text(json.dumps(result, separators=(",", ":")) + "\n", encoding="utf8")
