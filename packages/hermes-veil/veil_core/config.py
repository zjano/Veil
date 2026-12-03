"""Configuration loading for Veil.

Precedence (lowest → highest):
  1. built-in defaults
  2. ``~/.veil/config.json`` (or ``$VEIL_CONFIG``)
  3. ``VEIL_*`` environment variables
"""

import copy
import json
import os

from .pseudonym import default_key_path, resolve_veil_home

DEFAULT_CONFIG = {
    "enabled": True,
    "notify": True,
    "debug": False,
    "systemPrompt": True,
    "toolResults": True,
    "keyFile": "",
    "extraTlds": [],
    "types": {},
    "customRules": [],
    "restore": {
        "enabled": True,
    },
    "allowlist": {
        "values": ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
        "domains": [],
        "ips": [],
        "names": [],
    },
    "judge": {
        "enabled": True,
        "baseUrl": "http://127.0.0.1:11434/v1",
        "apiKey": "",
        "model": "",
        "timeoutMs": 4000,
        "retryAfterMs": 60000,
        "maxCharsPerText": 8000,
        "maxTextsPerCall": 12,
        "maxCallsPerStep": 3,
        "judgeCode": False,
        "temperature": 0,
    },
}


def _is_dict(value):
    return isinstance(value, dict)


def deep_merge(base, override):
    if not _is_dict(override):
        return base
    out = copy.deepcopy(base)
    for key, value in override.items():
        if value is None:
            continue
        if _is_dict(value) and _is_dict(base.get(key)):
            out[key] = deep_merge(base[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def default_config_path(env=None):
    env = env or os.environ
    return env.get("VEIL_CONFIG", "").strip() or os.path.join(resolve_veil_home(env), "config.json")


def _env_overrides(env):
    out = {}

    def to_bool(name):
        raw = (env.get(name) or "").strip().lower()
        if raw in {"1", "true", "yes", "on"}:
            return True
        if raw in {"0", "false", "no", "off"}:
            return False
        return None

    def to_str(name):
        raw = (env.get(name) or "").strip()
        return raw or None

    def to_num(name):
        try:
            value = float(env.get(name, ""))
        except (TypeError, ValueError):
            return None
        return value if value > 0 else None

    for name, key in (
        ("VEIL_ENABLED", "enabled"),
        ("VEIL_NOTIFY", "notify"),
        ("VEIL_DEBUG", "debug"),
    ):
        value = to_bool(name)
        if value is not None:
            out[key] = value

    judge = {}
    judge_enabled = to_bool("VEIL_JUDGE_ENABLED")
    if judge_enabled is not None:
        judge["enabled"] = judge_enabled
    for name, key in (
        ("VEIL_JUDGE_BASE_URL", "baseUrl"),
        ("VEIL_JUDGE_API_KEY", "apiKey"),
        ("VEIL_JUDGE_MODEL", "model"),
    ):
        value = to_str(name)
        if value:
            judge[key] = value
    timeout = to_num("VEIL_JUDGE_TIMEOUT_MS")
    if timeout:
        judge["timeoutMs"] = timeout
    judge_code = to_bool("VEIL_JUDGE_CODE")
    if judge_code is not None:
        judge["judgeCode"] = judge_code
    if judge:
        out["judge"] = judge

    allow = to_str("VEIL_ALLOWLIST")
    if allow:
        out["allowlist"] = {"values": [item.strip() for item in allow.split(",") if item.strip()]}
    return out


def load_config(config_file=None, env=None):
    env = env or os.environ
    path = (config_file or "").strip() or default_config_path(env)
    config = copy.deepcopy(DEFAULT_CONFIG)

    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as handle:
                file_config = json.load(handle)
            config = deep_merge(config, file_config)
        except Exception as error:  # a broken config must not take the agent down
            config["__load_error"] = str(error)

    config = deep_merge(config, _env_overrides(env))
    if not isinstance(config.get("keyFile"), str) or not config.get("keyFile"):
        config["keyFile"] = default_key_path(resolve_veil_home(env))
    config["__config_path"] = path
    return config
