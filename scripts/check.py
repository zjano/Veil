"""Dry-run the Veil redaction pipeline against a string.

Usage:
    python scripts/check.py "手机号 13800138000，姓名 张三"
    python scripts/check.py --no-judge "password: P@ssw0rd!"
    python scripts/check.py --config ~/.veil/config.json "..."
"""

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packages" / "hermes-veil"))

from veil_core.bypass import is_bypassed  # noqa: E402
from veil_core.config import load_config  # noqa: E402
from veil_core.redactor import Redactor  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="Run Veil over a string")
    parser.add_argument("text", help="text to redact")
    parser.add_argument("--config", help="path to config.json")
    parser.add_argument("--no-judge", action="store_true", help="disable the LLM judge")
    args = parser.parse_args()

    if is_bypassed():
        print(json.dumps({"text": args.text, "findings": [], "bypass": True}, ensure_ascii=False, indent=2))
        return 0

    config = load_config(args.config)
    if args.no_judge:
        config["judge"]["enabled"] = False
    redactor = Redactor(config)
    result = redactor.redact_text(args.text)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
