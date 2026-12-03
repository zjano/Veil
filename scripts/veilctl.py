"""Toggle Veil's runtime bypass switch.

Usage:
    python scripts/veilctl.py on
    python scripts/veilctl.py off
    python scripts/veilctl.py off --minutes 30
    python scripts/veilctl.py toggle
    python scripts/veilctl.py status

`off` makes the plugins send raw messages (no rules, no judge) until `on`.
The switch is a file at ~/.veil/bypass, so no restart is needed.
"""

import argparse
import os
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packages" / "hermes-veil"))

from veil_core.bypass import bypass_path, is_bypassed  # noqa: E402


def _read_expiry(path):
    try:
        raw = Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw:
        return 0
    try:
        return int(float(raw))
    except ValueError:
        return 0


def show_status():
    path = Path(bypass_path())
    active = is_bypassed()
    if active:
        print("Veil: OFF（原始消息直通，规则与模型评审都跳过）")
    else:
        print("Veil: ON（脱敏生效）")

    if path.exists():
        expiry = _read_expiry(path)
        if not expiry:
            print(f"  开关文件: {path}（无到期时间）")
        elif expiry > time.time() * 1000:
            minutes = max(1, round((expiry - time.time() * 1000) / 60000))
            print(f"  开关文件: {path}（约 {minutes} 分钟后自动恢复）")
        else:
            print(f"  开关文件: {path}（已过期，脱敏已自动恢复）")
    elif active:
        print("  来源: 环境变量 VEIL_BYPASS")
    else:
        print(f"  开关文件: {path}（不存在）")


def turn_off(minutes):
    path = Path(bypass_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    if minutes and minutes > 0:
        until = int(time.time() * 1000) + int(minutes * 60000)
        path.write_text(f"{until}\n", encoding="utf-8")
        print(f"Veil: OFF（原始消息直通，约 {minutes:g} 分钟后自动恢复）")
    else:
        path.write_text("", encoding="utf-8")
        print("Veil: OFF（原始消息直通，直到执行 veilctl.py on）")
    print("  注意：关闭期间敏感信息会原样发给模型 provider。")
    print(f"  开关文件: {path}")


def turn_on():
    path = Path(bypass_path())
    try:
        path.unlink()
        print("Veil: ON（脱敏已恢复）")
    except FileNotFoundError:
        print("Veil: 已经是 ON（没有开关文件）")
    if (os.environ.get("VEIL_BYPASS") or "").strip().lower() in {"1", "true", "yes", "on"}:
        print("  注意：环境变量 VEIL_BYPASS 仍然强制关闭脱敏，重启进程或取消该变量后才完全恢复。")


def main():
    parser = argparse.ArgumentParser(description="Toggle Veil redaction at runtime")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("on", help="enable redaction")
    off = subparsers.add_parser("off", help="send raw messages")
    off.add_argument("--minutes", type=float, help="auto-restore after N minutes")
    toggle = subparsers.add_parser("toggle", help="toggle the switch")
    toggle.add_argument("--minutes", type=float, help="auto-restore after N minutes when turning off")
    subparsers.add_parser("status", help="show the current state")

    args = parser.parse_args()
    if args.command == "on":
        turn_on()
    elif args.command == "off":
        turn_off(args.minutes)
    elif args.command == "toggle":
        if is_bypassed():
            turn_on()
        else:
            turn_off(args.minutes)
    else:
        show_status()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
