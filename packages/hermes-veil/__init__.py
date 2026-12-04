"""Veil — Hermes Agent plugin entry point.

Registers:
- ``llm_request`` middleware: rewrites every message in the provider request
  before it is sent (user prompt, system prompt, history, tool results).
- ``transform_tool_result`` hook: redacts tool output before it enters context.
- ``transform_terminal_output`` hook: redacts foreground terminal output.

A user message that starts with ``!!!`` bypasses redaction for that message and
the tool results of the current turn; everything else stays redacted.

Configuration is shared with the dsh plugin through ``~/.veil/config.json``.
"""

import logging
import os
import sys

_PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
# Hermes loads directory plugins as ``hermes_plugins.<slug>``. Importing the core under
# that same prefix lets a plugin reload evict it; a bare top-level ``veil_core`` would
# keep serving the previous load's code after an update. Standalone imports keep the path.
if __package__:
    _CORE = f"{__package__}.veil_core"
else:
    if _PLUGIN_DIR not in sys.path:
        sys.path.insert(0, _PLUGIN_DIR)
    _CORE = "veil_core"

from importlib import import_module  # noqa: E402

_turn = import_module(f"{_CORE}.turn")
_config = import_module(f"{_CORE}.config")
_redactor = import_module(f"{_CORE}.redactor")
_request = import_module(f"{_CORE}.request")

load_config = _config.load_config
Redactor = _redactor.Redactor
redact_request = _request.redact_request
strip_turn_marker = _request.strip_turn_marker

logger = logging.getLogger("hermes.plugin.veil")


def _count_types(findings):
    counts = {}
    for finding in findings:
        counts[finding["type"]] = counts.get(finding["type"], 0) + 1
    return ", ".join(f"{count} {name}" for name, count in sorted(counts.items()))


def register(ctx):
    config = load_config()
    if config.get("__load_error"):
        logger.warning("veil: cannot read %s: %s", config.get("__config_path"), config["__load_error"])
    if not config.get("enabled", True):
        logger.info("veil: disabled by %s", config.get("__config_path"))
        return

    redactor = Redactor(config, logger=logger)
    logger.info(
        "veil: loaded (config=%s, judge=%s, bypass=!!! turn prefix)",
        config.get("__config_path"),
        "on" if redactor.judge else "off",
    )

    def _turn_key(kwargs):
        return (kwargs.get("session_id"), kwargs.get("turn_id"), kwargs.get("task_id"))

    def on_llm_request(**kwargs):
        request = kwargs.get("request")
        if request is None:
            return None
        keys = _turn_key(kwargs)
        new_request, original, stripped = strip_turn_marker(request)
        bypassed = original is not None
        if bypassed:
            _turn.activate(keys)
            skip = {original, stripped}
        else:
            _turn.clear(keys)
            skip = None
        try:
            redacted, findings = redact_request(new_request, redactor, skip_texts=skip)
        except Exception:  # fail open: never break the provider call
            logger.exception("veil: llm_request failed; request left unchanged")
            return None
        if not findings and redacted is request:
            return None
        if findings:
            logger.debug("veil: request redacted (%s)", _count_types(findings))
        reason = f"redacted {len(findings)} sensitive item(s)" if findings else "removed !!! bypass marker"
        return {"request": redacted, "source": "veil", "reason": reason}

    def redact_string(value, label, **kwargs):
        if _turn.is_active(_turn_key(kwargs)):
            return None
        if not isinstance(value, str) or not value:
            return None
        try:
            result = redactor.redact_text(value)
            redacted = result["text"]
            findings = result["findings"]
        except Exception:
            logger.exception("veil: %s redaction failed; value left unchanged", label)
            return None
        if not findings:
            return None
        logger.debug("veil: %s redacted (%s)", label, _count_types(findings))
        return redacted

    def on_tool_result(**kwargs):
        return redact_string(kwargs.get("result"), "tool result", **kwargs)

    def on_terminal_output(**kwargs):
        return redact_string(kwargs.get("output"), "terminal output", **kwargs)

    def on_llm_output(**kwargs):
        text = kwargs.get("response_text")
        if not isinstance(text, str) or not text:
            return None
        restored = redactor.restore(text)
        return restored if restored != text else None

    ctx.register_middleware("llm_request", on_llm_request)
    ctx.register_hook("transform_tool_result", on_tool_result)
    ctx.register_hook("transform_terminal_output", on_terminal_output)
    ctx.register_hook("transform_llm_output", on_llm_output)
