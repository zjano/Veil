"""Runtime bypass switch shared by both Veil plugins.

If ``$VEIL_HOME/bypass`` exists (default ``~/.veil/bypass``) or
``VEIL_BYPASS=1``, every hook returns the original message untouched: no
rules, no judge, no notice. The file may contain an epoch-milliseconds expiry;
an empty file means "until switched off".
"""

import os
import time

from .pseudonym import resolve_veil_home


def bypass_path(env=None):
    return os.path.join(resolve_veil_home(env), "bypass")


def is_bypassed(env=None):
    env = env or os.environ
    flag = (env.get("VEIL_BYPASS") or "").strip().lower()
    if flag in {"1", "true", "yes", "on"}:
        return True

    try:
        with open(bypass_path(env), "r", encoding="utf-8") as handle:
            raw = handle.read().strip()
    except OSError:
        return False

    if not raw:
        return True
    try:
        until = float(raw)
    except ValueError:
        return True
    if until <= 0:
        return True
    return time.time() * 1000 < until
