"""Redact a text file offline with the same Veil rules used by the plugins.

Usage:
    python scripts/veilfile.py notes.txt
    python scripts/veilfile.py notes.txt -o notes.redacted.txt
    python scripts/veilfile.py .env --no-judge
    python scripts/veilfile.py config.yaml --stdout
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packages" / "hermes-veil"))

from veil_core.bypass import is_bypassed  # noqa: E402
from veil_core.config import load_config  # noqa: E402
from veil_core.redactor import Redactor  # noqa: E402


def read_text(path):
    data = path.read_bytes()
    for encoding in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise SystemExit(f"[error] {path} is not a UTF-8/GB18030 text file")


def main():
    parser = argparse.ArgumentParser(description="Redact a text file with Veil")
    parser.add_argument("input", help="file to redact")
    parser.add_argument("-o", "--output", help="output path (default: <name>.redacted<ext>)")
    parser.add_argument("--config", help="path to config.json")
    parser.add_argument("--no-judge", action="store_true", help="disable the LLM judge")
    parser.add_argument("--stdout", action="store_true", help="print the redacted text instead of writing a file")
    args = parser.parse_args()

    source = Path(args.input).expanduser()
    if not source.is_file():
        raise SystemExit(f"[error] not a file: {source}")

    text = read_text(source)
    if is_bypassed():
        print("[warn] Veil bypass is active; file left unchanged", file=sys.stderr)
        if args.stdout:
            sys.stdout.write(text)
        return 0

    config = load_config(args.config)
    if args.no_judge:
        config["judge"]["enabled"] = False
    redactor = Redactor(config)
    result = redactor.redact_text(text)

    if args.stdout:
        sys.stdout.write(result["text"])
    else:
        destination = (
            Path(args.output).expanduser()
            if args.output
            else source.with_name(f"{source.stem}.redacted{source.suffix}")
        )
        destination.write_text(result["text"], encoding="utf-8")
        print(f"[ok] wrote {destination}", file=sys.stderr)

    counts = Counter(finding["type"] for finding in result["findings"])
    print(
        json.dumps(
            {
                "input": str(source),
                "findings": len(result["findings"]),
                "types": dict(sorted(counts.items())),
            },
            ensure_ascii=False,
        ),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
