"""Install the Veil plugins into Hermes Agent and/or DeepSeek Harness.

Usage:
    python scripts/install.py hermes [--home ~/.hermes]
    python scripts/install.py dsh --profile <name> [--dsh-home ~/.dsh]
    python scripts/install.py opencode [--project <dir>]

The script copies the plugin files and enables the plugin. It never touches
``~/.veil/config.json`` or the key file.
"""

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HERMES_SOURCE = REPO / "packages" / "hermes-veil"
DSH_SOURCE = REPO / "packages" / "dsh-veil"
OPENCODE_SOURCE = REPO / "packages" / "opencode-veil"


def opencode_config_home():
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "opencode"


def default_home(name):
    return Path(os.environ.get(f"{name.upper()}_HOME") or (Path.home() / f".{name}")).expanduser()


def copy_tree(source, destination, skip=()):
    destination.mkdir(parents=True, exist_ok=True)
    for item in source.iterdir():
        if item.name in skip or item.name == "__pycache__":
            continue
        target = destination / item.name
        if item.is_dir():
            copy_tree(item, target, skip=skip)
        else:
            shutil.copy2(item, target)


def install_hermes(args):
    home = Path(args.home).expanduser() if args.home else default_home("hermes")
    destination = home / "plugins" / "veil"
    copy_tree(HERMES_SOURCE, destination, skip=("tests", "__pycache__"))
    print(f"[ok] Hermes plugin copied to {destination}")
    print("Next steps:")
    print(f"  1. hermes plugins enable veil")
    print(f"  2. restart Hermes (the plugin loads on the next CLI/gateway start)")
    print(f"  3. edit {Path.home() / '.veil' / 'config.json'} to configure the judge model")
    print("  Verify: python scripts/check.py \"手机号 13800138000，姓名 张三\"")


def install_dsh(args):
    dsh_home = Path(args.dsh_home).expanduser() if args.dsh_home else default_home("dsh")
    profile_dir = dsh_home / "profiles" / args.profile
    if not profile_dir.is_dir():
        print(f"[error] profile not found: {profile_dir}", file=sys.stderr)
        print("Create/launch the profile once in dsh, then re-run this command.", file=sys.stderr)
        return 1

    modules_dir = dsh_home / "profiles" / "node_modules"
    destination = modules_dir / "dsh-veil"
    copy_tree(DSH_SOURCE, destination, skip=("test", "node_modules"))

    manifest_path = profile_dir / "package.json"
    manifest = {}
    if manifest_path.exists():
        backup = manifest_path.with_suffix(".json.veil.bak")
        if not backup.exists():
            shutil.copy2(manifest_path, backup)
        with open(manifest_path, "r", encoding="utf-8-sig") as handle:
            manifest = json.load(handle)

    dependencies = manifest.setdefault("dependencies", {})
    dependencies["dsh-veil"] = "0.1.0"

    dsh_config = manifest.setdefault("dsh", {})
    profile_config = dsh_config.setdefault("profile", {})
    bundles = profile_config.setdefault("bundles", [])
    if "dsh-veil" not in bundles:
        bundles.append("dsh-veil")

    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2)
        handle.write("\n")

    print(f"[ok] dsh plugin copied to {destination}")
    print(f"[ok] {manifest_path} updated (backup: {manifest_path.with_suffix('.json.veil.bak')})")
    print("Next steps:")
    print(f"  1. restart dsh with --profile {args.profile}")
    print(f"  2. edit {Path.home() / '.veil' / 'config.json'} to configure the judge model")
    print("  dsh needs Node 24.9+; check with: node -v")
    print("  Verify: node packages/dsh-veil/test/detectors.test.mjs (or npm test in packages/dsh-veil)")
    return 0


def install_opencode(args):
    if args.project:
        root = Path(args.project).expanduser().resolve()
        destination = root / ".opencode" / "plugins" / "veil"
    else:
        destination = opencode_config_home() / "plugins" / "veil"
    copy_tree(OPENCODE_SOURCE, destination, skip=("test", "node_modules"))
    print(f"[ok] OpenCode plugin copied to {destination}")
    print("Next steps:")
    print("  1. restart OpenCode (or run: opencode service restart)")
    print("  2. OpenCode discovers .opencode/plugins/ and ~/.config/opencode/plugins/ automatically")
    print(f"  3. edit {Path.home() / '.veil' / 'config.json'} to configure the judge model")
    print("  Verify: python scripts/check.py --no-judge \"手机 13800138000\"")
    print("  Bypass: python scripts/veilctl.py off")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Install Veil plugins")
    subparsers = parser.add_subparsers(dest="target", required=True)

    hermes = subparsers.add_parser("hermes", help="install the Hermes Agent plugin")
    hermes.add_argument("--home", help="Hermes home (default: ~/.hermes or $HERMES_HOME)")
    hermes.set_defaults(func=install_hermes)

    dsh = subparsers.add_parser("dsh", help="install the DeepSeek Harness plugin")
    dsh.add_argument("--profile", required=True, help="dsh profile name")
    dsh.add_argument("--dsh-home", help="dsh home (default: ~/.dsh or $DSH_HOME)")
    dsh.set_defaults(func=install_dsh)

    opencode = subparsers.add_parser("opencode", help="install the OpenCode plugin")
    opencode.add_argument("--project", help="install into <project>/.opencode/plugins instead of the global config")
    opencode.set_defaults(func=install_opencode)

    args = parser.parse_args()
    return args.func(args) or 0


if __name__ == "__main__":
    raise SystemExit(main())
