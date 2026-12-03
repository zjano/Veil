"""Veil — Hermes Agent plugin entry point.

Registers:
- ``llm_request`` middleware: rewrites every message in the provider request
  before it is sent (user prompt, system prompt, history, tool results).
- ``transform_tool_result`` hook: redacts tool output before it enters context.
- ``transform_terminal_output`` hook: redacts foreground terminal output.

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

_bypass = import_module(f"{_CORE}.bypass")
_config = import_module(f"{_CORE}.config")
_redactor = import_module(f"{_CORE}.redactor")
_request = import_module(f"{_CORE}.request")

is_bypassed = _bypass.is_bypassed
load_config = _config.load_config
Redactor = _redactor.Redactor
redact_request = _request.redact_request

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
        "veil: loaded (config=%s, judge=%s, bypass=%s)",
        config.get("__config_path"),
        "on" if redactor.judge else "off",
        "on" if is_bypassed() else "off",
    )

    def on_llm_request(**kwargs):
        if is_bypassed():
            return None
        request = kwargs.get("request")
        if request is None:
            return None
        try:
            new_request, findings = redact_request(request, redactor)
        except Exception:  # fail open: never break the provider call
            logger.exception("veil: llm_request failed; request left unchanged")
            return None
        if not findings:
            return None
        logger.debug("veil: request redacted (%s)", _count_types(findings))
        return {
            "request": new_request,
            "source": "veil",
            "reason": f"redacted {len(findings)} sensitive item(s)",
        }

    def redact_string(value, label):
        if is_bypassed():
            return None
        if not isinstance(value, str) or not value:
            return None
        try:
            redacted, findings = redactor.redact_text(value)
        except Exception:
            logger.exception("veil: %s redaction failed; value left unchanged", label)
            return None
        if not findings:
            return None
        logger.debug("veil: %s redacted (%s)", label, _count_types(findings))
        return redacted

    def on_tool_result(**kwargs):
        return redact_string(kwargs.get("result"), "tool result")

    def on_terminal_output(**kwargs):
        return redact_string(kwargs.get("output"), "terminal output")

    def on_llm_output(**kwargs):
        if is_bypassed():
            return None
        text = kwargs.get("response_text")
        if not isinstance(text, str) or not text:
            return None
        restored = redactor.restore(text)
        return restored if restored != text else None

    ctx.register_middleware("llm_request", on_llm_request)
    ctx.register_hook("transform_tool_result", on_tool_result)
    ctx.register_hook("transform_terminal_output", on_terminal_output)
    ctx.register_hook("transform_llm_output", on_llm_output)
