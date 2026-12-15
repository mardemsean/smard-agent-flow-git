"""Find passages for a human readability review of the handoff Markdown source."""
import argparse
from pathlib import Path
import re

FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
DOCUMENT = re.compile(r"(?<!\[)`(docs/[^()`]+\.md)`(?!\])")


def findings(lines):
    fence = ""
    heading = ""
    for number, line in enumerate(lines, 1):
        marker = FENCE.match(line)
        if fence:
            if line.strip().startswith(fence) and set(line.strip()) == {fence[0]}:
                fence = ""
            continue
        if marker:
            fence = marker[1]
            heading = ""
            continue
        if line.startswith("#"):
            heading = line.lstrip("# ").strip()
            continue
        if not line.strip():
            continue
        if heading and line.startswith("|"):
            yield number, f"Table opens '{heading}' without a prose preamble"
        heading = ""
        for path in DOCUMENT.findall(line):
            yield number, f"Bare document reference: {path}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    source = parser.parse_args().source
    print(f"# Readability audit of {source.name}")
    for number, finding in findings(source.read_text(encoding="utf-8").splitlines()):
        print(f"- L{number}: {finding}")
