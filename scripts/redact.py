"""Quick redaction check for one text.

Usage:
    python scripts/redact.py "手机 13800138000，服务器 10.1.2.3"
    python scripts/redact.py --no-judge "密码 P@ssw0rd!"
    echo "钱包 0x52908400098527886E0F7030069857D2E4169EE7" | python scripts/redact.py

Output is the rewritten text only (no JSON). A leading ``!!!`` is stripped and
the text is printed unchanged, matching the plugin's per-turn bypass.
"""

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packages" / "hermes-veil"))

from veil_core.config import load_config  # noqa: E402
from veil_core.redactor import Redactor  # noqa: E402

BYPASS_PREFIX = "!!!"


def main():
    parser = argparse.ArgumentParser(description="Redact one text and print the result")
    parser.add_argument("text", nargs="*", help="text to redact; omit to read stdin")
    parser.add_argument("--config", help="path to config.json")
    parser.add_argument("--no-judge", action="store_true", help="disable the LLM judge")
    args = parser.parse_args()

    text = " ".join(args.text) if args.text else sys.stdin.read().rstrip("\r\n")
    stripped = text.lstrip()
    if stripped.startswith(BYPASS_PREFIX):
        rest = stripped[len(BYPASS_PREFIX):]
        if rest[:1] in (" ", "\t"):
            rest = rest[1:]
        leading = text[: len(text) - len(stripped)]
        sys.stdout.write(leading + rest + "\n")
        return 0

    config = load_config(args.config)
    if args.no_judge:
        config["judge"]["enabled"] = False
    result = Redactor(config).redact_text(text)
    sys.stdout.write(result["text"] + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
