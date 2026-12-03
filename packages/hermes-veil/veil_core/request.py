"""Rewrite an OpenAI/Anthropic/Responses provider request before it is sent.

Only model-facing text fields are touched:

- chat: ``messages[].content`` (string or text blocks) and ``system``
- Responses API: ``input`` (string or input items) and ``instructions``
- legacy completions: ``prompt``

Tool schemas, tool names, model names, and sampling settings are left alone.
Tool calls produced by the model (``tool_use.input`` / ``arguments``) are also
left alone: they are model output and already operate on redacted content.
"""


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


def redact_request(request, redactor):
    """Return (new_request, findings); the input request is never mutated."""
    if not isinstance(request, dict):
        return request, []
    texts = collect_request_texts(request)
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
