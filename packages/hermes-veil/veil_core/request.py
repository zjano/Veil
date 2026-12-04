"""Rewrite an OpenAI/Anthropic/Responses provider request before it is sent.

Only model-facing text fields are touched:

- chat: ``messages[].content`` (string or text blocks) and ``system``
- Responses API: ``input`` (string or input items) and ``instructions``
- legacy completions: ``prompt``

Tool schemas, tool names, model names, and sampling settings are left alone.
Tool calls produced by the model (``tool_use.input`` / ``arguments``) are also
left alone: they are model output and already operate on redacted content.
"""

import copy

BYPASS_PREFIX = "!!!"


def _strip_marker(text):
    """Remove a leading ``!!!`` marker; return the original text or None."""
    if not isinstance(text, str) or not text:
        return None
    lead = len(text) - len(text.lstrip())
    body = text[lead:]
    if not body.startswith(BYPASS_PREFIX):
        return None
    body = body[len(BYPASS_PREFIX):]
    if body[:1] in (" ", "\t"):
        body = body[1:]
    return text[:lead] + body


def _scan_content(content):
    """Return (kind, index, original, stripped).

    ``kind`` is ``string``/``item`` when a marker was found, ``text`` when a
    text block exists without a marker, and ``none`` when the container has no
    text block at all (tool-result-only user message).
    """
    if isinstance(content, str):
        stripped = _strip_marker(content)
        if stripped is not None:
            return "string", None, content, stripped
        return "text", None, None, None
    if isinstance(content, list):
        for index, item in enumerate(content):
            if isinstance(item, str):
                stripped = _strip_marker(item)
                if stripped is not None:
                    return "string", index, item, stripped
                return "text", None, None, None
            if isinstance(item, dict) and item.get("type") in (None, "text", "input_text"):
                text = item.get("text")
                if isinstance(text, str):
                    stripped = _strip_marker(text)
                    if stripped is not None:
                        return "item", index, text, stripped
                    return "text", None, None, None
        return "none", None, None, None
    return "none", None, None, None


def _scan_container(container):
    if not isinstance(container, dict):
        return "none", None, None, None
    content = container.get("content")
    if isinstance(content, list) and any(
        isinstance(item, dict) and item.get("type") in ("tool_result", "tool-result", "function_call_output")
        for item in content
    ):
        # A user-role message carrying tool output is not a user instruction;
        # never let tool content turn on the bypass.
        return "none", None, None, None
    return _scan_content(content)


def _apply_to_container(container, kind, index, stripped):
    if kind == "string":
        if isinstance(container.get("content"), list):
            container["content"][index] = stripped
        else:
            container["content"] = stripped
    elif kind == "item":
        container["content"][index]["text"] = stripped


def strip_turn_marker(request):
    """Return (new_request, original_text, stripped_text).

    Only the newest user *text* message is considered. A tool-result-only user
    message (Anthropic shape) is skipped so an injected tool output can never
    turn on the bypass; the real user instruction earlier in the request still
    counts, which keeps the flag stable across the tool loop of one turn.
    """
    if not isinstance(request, dict):
        return request, None, None

    messages = request.get("messages")
    if isinstance(messages, list):
        for index in range(len(messages) - 1, -1, -1):
            message = messages[index]
            if not isinstance(message, dict) or message.get("role") != "user":
                continue
            kind, block, original, stripped = _scan_container(message)
            if kind in {"string", "item"}:
                new_request = copy.deepcopy(request)
                _apply_to_container(new_request["messages"][index], kind, block, stripped)
                return new_request, original, stripped
            if kind == "text":
                break
            # kind == "none": no text block (tool results); keep looking earlier.

    raw_input = request.get("input")
    if isinstance(raw_input, str):
        stripped = _strip_marker(raw_input)
        if stripped is not None:
            new_request = copy.deepcopy(request)
            new_request["input"] = stripped
            return new_request, raw_input, stripped
    elif isinstance(raw_input, list):
        for index in range(len(raw_input) - 1, -1, -1):
            item = raw_input[index]
            if not isinstance(item, dict) or item.get("role") != "user":
                continue
            kind, block, original, stripped = _scan_container(item)
            if kind in {"string", "item"}:
                new_request = copy.deepcopy(request)
                _apply_to_container(new_request["input"][index], kind, block, stripped)
                return new_request, original, stripped
            if kind == "text":
                break

    prompt = request.get("prompt")
    if isinstance(prompt, str):
        stripped = _strip_marker(prompt)
        if stripped is not None:
            new_request = copy.deepcopy(request)
            new_request["prompt"] = stripped
            return new_request, prompt, stripped
    return request, None, None


def _collect_content(content, out):
    if isinstance(content, str):
        if content:
            out.append(content)
        return
    if not isinstance(content, list):
        return
    for item in content:
        if isinstance(item, str):
            if item:
                out.append(item)
            continue
        if not isinstance(item, dict):
            continue
        text = item.get("text")
        if isinstance(text, str) and text:
            out.append(text)
        if "content" in item:
            _collect_content(item.get("content"), out)
        output = item.get("output")
        if isinstance(output, str) and output:
            out.append(output)


def _collect_message(message, out):
    if not isinstance(message, dict):
        return
    _collect_content(message.get("content"), out)
    output = message.get("output")
    if isinstance(output, str) and output:
        out.append(output)


def collect_request_texts(request):
    """Collect model-bound strings, newest messages first (judge budget order)."""
    texts = []
    for key in ("system", "instructions", "prompt"):
        value = request.get(key)
        if isinstance(value, str):
            if value:
                texts.append(value)
        else:
            _collect_content(value, texts)

    messages = request.get("messages")
    if isinstance(messages, list):
        for message in reversed(messages):
            _collect_message(message, texts)

    raw_input = request.get("input")
    if isinstance(raw_input, str):
        if raw_input:
            texts.append(raw_input)
    elif isinstance(raw_input, list):
        for item in reversed(raw_input):
            _collect_message(item, texts)
    return texts


def _rewrite_content(content, results, findings):
    if isinstance(content, str):
        result = results.get(content)
        if result and result["findings"]:
            findings.extend(result["findings"])
            return result["text"]
        return content
    if not isinstance(content, list):
        return content

    changed = False
    out = []
    for item in content:
        new_item = item
        if isinstance(item, str):
            result = results.get(item)
            if result and result["findings"]:
                findings.extend(result["findings"])
                new_item = result["text"]
                changed = True
        elif isinstance(item, dict):
            new_item = _rewrite_content_item(item, results, findings)
            if new_item is not item:
                changed = True
        out.append(new_item)
    return out if changed else content


def _rewrite_content_item(item, results, findings):
    changed = False
    out = dict(item)
    text = item.get("text")
    if isinstance(text, str) and text:
        result = results.get(text)
        if result and result["findings"]:
            findings.extend(result["findings"])
            out["text"] = result["text"]
            changed = True
    if "content" in item:
        rewritten = _rewrite_content(item.get("content"), results, findings)
        if rewritten is not item.get("content"):
            out["content"] = rewritten
            changed = True
    output = item.get("output")
    if isinstance(output, str) and output:
        result = results.get(output)
        if result and result["findings"]:
            findings.extend(result["findings"])
            out["output"] = result["text"]
            changed = True
    return out if changed else item


def _rewrite_message(message, results, findings):
    if not isinstance(message, dict):
        return message
    changed = False
    out = dict(message)
    if "content" in message:
        rewritten = _rewrite_content(message.get("content"), results, findings)
        if rewritten is not message.get("content"):
            out["content"] = rewritten
            changed = True
    output = message.get("output")
    if isinstance(output, str) and output:
        result = results.get(output)
        if result and result["findings"]:
            findings.extend(result["findings"])
            out["output"] = result["text"]
            changed = True
    return out if changed else message


def redact_request(request, redactor, skip_texts=None):
    """Return (new_request, findings); the input request is never mutated.

    ``skip_texts`` lets the caller keep specific strings (the turn's ``!!!``
    message) out of redaction while the rest of the request is still cleaned.
    """
    if not isinstance(request, dict):
        return request, []
    texts = collect_request_texts(request)
    if skip_texts:
        texts = [text for text in texts if text not in skip_texts]
    if not texts:
        return request, []
    results = redactor.redact_many(texts)

    findings = []
    changed = False
    out = dict(request)

    for key in ("system", "instructions", "prompt"):
        value = request.get(key)
        if isinstance(value, str):
            result = results.get(value)
            if result and result["findings"]:
                findings.extend(result["findings"])
                out[key] = result["text"]
                changed = True
        elif isinstance(value, list):
            rewritten = _rewrite_content(value, results, findings)
            if rewritten is not value:
                out[key] = rewritten
                changed = True

    messages = request.get("messages")
    if isinstance(messages, list):
        rewritten_messages = []
        messages_changed = False
        for message in messages:
            rewritten = _rewrite_message(message, results, findings)
            if rewritten is not message:
                messages_changed = True
            rewritten_messages.append(rewritten)
        if messages_changed:
            out["messages"] = rewritten_messages
            changed = True

    raw_input = request.get("input")
    if isinstance(raw_input, str):
        result = results.get(raw_input)
        if result and result["findings"]:
            findings.extend(result["findings"])
            out["input"] = result["text"]
            changed = True
    elif isinstance(raw_input, list):
        rewritten_input = []
        input_changed = False
        for item in raw_input:
            rewritten = _rewrite_message(item, results, findings)
            if rewritten is not item:
                input_changed = True
            rewritten_input.append(rewritten)
        if input_changed:
            out["input"] = rewritten_input
            changed = True

    return (out if changed else request), findings
