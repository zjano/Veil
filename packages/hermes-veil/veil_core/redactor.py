"""Veil redaction pipeline for Hermes: rules + optional LLM judge."""

import hashlib
import json
import logging
import re
import urllib.error
import urllib.request

from .detectors import (
    TYPE_PRIORITIES,
    compile_custom_rules,
    find_pii,
    is_allowlisted,
    normalize_allowlist,
)
from .pseudonym import Pseudonymizer, load_or_create_key, placeholder_ranges

JUDGE_SYSTEM_PROMPT = """你是 "Veil" 的敏感信息审查器。你的唯一任务是找出文本中不应原样发送给第三方大模型的身份敏感信息。

需要报告的类型：
- PERSON：真实姓名（中文 2-4 字姓名、英文人名）
- USERNAME：用户名、登录账号、员工号
- ADDRESS：住址、收货地址、详细地址
- ID_NUMBER：身份证号、护照号、其他证件号
- OTHER：能唯一指向某个具体个人或组织的敏感标识

不要报告：
- 编程语言关键字、变量名、函数名、类名、包名、文件路径、文件名、扩展名
- 公共域名、公开产品/公司/技术名称、日期、时间、版本号、纯数字
- 示例占位符（如 example.com、your_name、xxx、{{name}}、<name>）
- 普通英文单词、代码片段、URL 路径、日志级别
- 文本中已经出现的 [[TYPE_hash]] 占位符

规则：
1. 只报告在原文中逐字出现的片段；不要改写、翻译、补全或推断。
2. 每个片段长度 2-100 个字符。
3. 同一个片段只报告一次。
4. 宁可漏报，也不要误报代码标识符或公共名称。
5. 只输出严格 JSON，不要 Markdown 代码块，不要解释。

输出格式：
{"segments":[{"id":"<段号>","spans":[{"text":"原文片段","type":"PERSON"}]}]}
没有发现时输出 {"segments":[]}"""

JUDGE_TYPES = {"PERSON", "USERNAME", "ADDRESS", "ID_NUMBER", "OTHER"}
TYPE_ALIASES = {
    "IP": "IPV4",
    "IPADDRESS": "IPV4",
    "EMAIL": "EMAIL",
    "PHONE": "PHONE",
    "PASSWORD": "PASSWORD",
    "SECRET": "SECRET",
    "ID_CARD": "ID_CARD",
    "DOMAIN": "DOMAIN",
}


def hash_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_json_object(raw):
    if not isinstance(raw, str):
        return None
    text = re.sub(r"^\s*```(?:json)?", "", raw)
    text = re.sub(r"```\s*$", "", text)
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start : index + 1])
                except json.JSONDecodeError:
                    return None
    return None


def prose_ranges(text, judge_code=False):
    if judge_code:
        return [(0, len(text))]
    code = []
    for match in re.finditer(r"```[\s\S]*?```|~~~[\s\S]*?~~~|`[^`\n]+`", text):
        code.append((match.start(), match.end()))
    code.sort()
    merged = []
    for start, end in code:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    prose = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            prose.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < len(text):
        prose.append((cursor, len(text)))
    return prose


class Judge:
    def __init__(self, base_url, api_key, model, timeout_ms, temperature=0, allowlist=None, transport=None):
        self.base_url = str(base_url or "").rstrip("/")
        self.api_key = str(api_key or "")
        self.model = str(model or "")
        self.timeout_ms = float(timeout_ms or 4000)
        self.temperature = temperature if isinstance(temperature, (int, float)) else 0
        self.allowlist = [item for item in (allowlist or []) if item][:200]
        self.transport = transport

    @property
    def ready(self):
        return bool(self.base_url and self.model)

    def judge(self, segments):
        """Return {segment_id: [{text, type}]}."""
        if not self.ready or not segments:
            return {}
        if self.transport is not None:
            return self.transport(segments)

        allow = ""
        if self.allowlist:
            allow = "\n\n以下内容已由用户列入白名单，不要报告：" + "、".join(self.allowlist)
        payload = {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": 1200,
            "messages": [
                {"role": "system", "content": JUDGE_SYSTEM_PROMPT + allow},
                {"role": "user", "content": json.dumps({"segments": segments}, ensure_ascii=False)},
            ],
        }
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={
                "content-type": "application/json",
                **({"authorization": f"Bearer {self.api_key}"} if self.api_key else {}),
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout_ms / 1000.0) as response:
            data = json.loads(response.read().decode("utf-8"))

        raw = ""
        choices = data.get("choices") or []
        if choices and isinstance(choices[0], dict):
            message = choices[0].get("message") or {}
            raw = message.get("content") or ""
        if not raw:
            raw = (data.get("message") or {}).get("content") or data.get("response") or ""
        if isinstance(raw, list):
            raw = "".join(part if isinstance(part, str) else (part or {}).get("text", "") for part in raw)

        parsed = extract_json_object(raw)
        out = {}
        if not isinstance(parsed, dict) or not isinstance(parsed.get("segments"), list):
            return out
        for segment in parsed["segments"]:
            if not isinstance(segment, dict):
                continue
            segment_id = str(segment.get("id", ""))
            if not segment_id or not isinstance(segment.get("spans"), list):
                continue
            spans = []
            for span in segment["spans"]:
                if len(spans) >= 50 or not isinstance(span, dict):
                    continue
                text = span.get("text")
                text = text.strip() if isinstance(text, str) else ""
                if len(text) < 2 or len(text) > 100:
                    continue
                raw_type = re.sub(r"[^A-Z0-9_]", "", str(span.get("type", "OTHER")).upper())
                redaction_type = TYPE_ALIASES.get(raw_type)
                if not redaction_type:
                    redaction_type = raw_type if raw_type in JUDGE_TYPES else "OTHER"
                spans.append({"text": text, "type": redaction_type})
            out[segment_id] = spans
        return out


class Redactor:
    def __init__(self, config, logger=None, transport=None, key=None):
        self.config = config
        self.logger = logger or logging.getLogger("hermes.plugin.veil")
        self.result_cache = {}
        self.segment_cache = {}
        self.judge_just_failed = False
        self.judge_failed_at = 0.0
        self.last_judge_log = 0.0
        self.stats = {"rules": 0, "judge": 0, "judge_calls": 0, "judge_failures": 0}
        self.custom_rules = compile_custom_rules(config.get("customRules"), self.logger)
        self.restore_enabled = (config.get("restore") or {}).get("enabled", True)

        if key is not None:
            self.pseudonymizer = Pseudonymizer(key=key, reverse=self.restore_enabled)
        else:
            try:
                self.pseudonymizer = Pseudonymizer(
                    key=load_or_create_key(config.get("keyFile")), reverse=self.restore_enabled
                )
            except Exception as error:
                self.logger.warning("veil: key file unavailable (%s); using a process-only key", error)
                import secrets

                self.pseudonymizer = Pseudonymizer(
                    key=secrets.token_hex(32), reverse=self.restore_enabled
                )

        judge_config = config.get("judge") or {}
        allowlist = normalize_allowlist(config.get("allowlist"))
        self.judge = None
        if judge_config.get("enabled", True) and judge_config.get("model"):
            self.judge = Judge(
                base_url=judge_config.get("baseUrl"),
                api_key=judge_config.get("apiKey"),
                model=judge_config.get("model"),
                timeout_ms=judge_config.get("timeoutMs"),
                temperature=judge_config.get("temperature", 0),
                allowlist=list(allowlist["values"]) + list(allowlist["names"]) + allowlist["domains"],
                transport=transport,
            )
        self.allowlist = allowlist

    def rules(self, text):
        return find_pii(
            text,
            {
                "allowlist": self.config.get("allowlist"),
                "types": self.config.get("types"),
                "extraTlds": self.config.get("extraTlds"),
                "customRules": self.custom_rules,
            },
        )

    def restore(self, text):
        """Restore placeholders issued by this process (memory-only)."""
        if not self.restore_enabled:
            return text
        return self.pseudonymizer.restore(text)

    def redact_text(self, text):
        return self.redact_many([text]).get(text, {"text": text, "findings": []})

    def redact_many(self, texts):
        seen = set()
        unique = []
        for text in texts:
            if isinstance(text, str) and text and text not in seen:
                seen.add(text)
                unique.append(text)
        results = {}
        pending = []
        for text in unique:
            cached = self.result_cache.get(hash_text(text))
            if cached:
                results[text] = cached
            else:
                pending.append(text)
        if not pending:
            return results

        self.judge_just_failed = False
        judge_candidates = self._judge_candidates(pending)
        for text in pending:
            spans = self.rules(text) + judge_candidates.get(text, [])
            redacted, findings = self._apply(text, spans)
            for finding in findings:
                self.stats["rules" if finding.get("via") == "rule" else "judge"] += 1
            value = {
                "text": redacted,
                "findings": [{"type": item["type"], "token": item["token"]} for item in findings],
            }
            if not self.judge_just_failed:
                self.result_cache[hash_text(text)] = value
            results[text] = value

        if len(self.result_cache) > 1200:
            self.result_cache.clear()
        if len(self.segment_cache) > 2400:
            self.segment_cache.clear()
        return results

    def _judge_candidates(self, texts):
        out = {text: [] for text in texts}
        if not self.judge:
            return out
        judge_config = self.config.get("judge") or {}
        import time

        retry_after_raw = judge_config.get("retryAfterMs")
        retry_after_ms = 60000.0 if retry_after_raw is None else float(retry_after_raw)
        if self.judge_failed_at > 0 and (time.time() * 1000 - self.judge_failed_at) < retry_after_ms:
            # The judge just failed: stay on the rule layer for a while instead
            # of paying the timeout on every step.
            self.judge_just_failed = True
            return out
        max_chars = int(judge_config.get("maxCharsPerText") or 8000)
        max_segments = int(judge_config.get("maxTextsPerCall") or 12)
        max_calls = int(judge_config.get("maxCallsPerStep") or 3)
        judge_code = bool(judge_config.get("judgeCode"))

        segments = []
        texts_with_segments = []
        for text in texts:
            ranges = prose_ranges(text, judge_code)
            own = []
            budget = max_chars
            for start, end in ranges:
                if budget <= 0 or len(segments) >= max_segments * max_calls:
                    break
                snippet = text[start : min(end, start + budget)]
                if len(snippet.strip()) < 2:
                    continue
                segment = {
                    "id": str(len(segments)),
                    "text": snippet,
                    "start": start,
                    "end": start + len(snippet),
                }
                segments.append(segment)
                own.append(segment)
                budget -= len(snippet)
            if own:
                texts_with_segments.append((text, own))

        if not segments:
            return out

        failed = False
        for offset in range(0, len(segments), max_segments):
            chunk = segments[offset : offset + max_segments]
            request = [
                segment for segment in chunk if hash_text(segment["text"]) not in self.segment_cache
            ]
            if request:
                try:
                    self.stats["judge_calls"] += 1
                    judged = self.judge.judge([{"id": s["id"], "text": s["text"]} for s in request])
                    for segment in request:
                        self.segment_cache[hash_text(segment["text"])] = judged.get(segment["id"], [])
                except Exception as error:
                    failed = True
                    self.judge_just_failed = True
                    self.stats["judge_failures"] += 1
                    import time

                    now = time.time()
                    self.judge_failed_at = now * 1000
                    if now - self.last_judge_log > 60:
                        self.last_judge_log = now
                        self.logger.warning(
                            "veil: judge unavailable (%s); rule redaction continues", error
                        )
            if failed:
                break

        for text, own in texts_with_segments:
            for segment in own:
                spans = self.segment_cache.get(hash_text(segment["text"]), [])
                enabled = self.config.get("types") or {}
                for span in spans:
                    for candidate in locate_span(text, span, segment["start"], segment["end"]):
                        if enabled.get(candidate["type"]) is False:
                            continue
                        if is_allowlisted(candidate["type"], candidate["value"], self.allowlist):
                            continue
                        out[text].append(candidate)
        return out

    def _apply(self, text, spans):
        protected = placeholder_ranges(text)
        usable = [
            span
            for span in spans
            if not any(span["start"] < end and start < span["end"] for start, end in protected)
        ]
        usable.sort(key=lambda span: (span["priority"], -(span["end"] - span["start"]), span["start"]))
        accepted = []
        for span in usable:
            if not any(span["start"] < other["end"] and other["start"] < span["end"] for other in accepted):
                accepted.append(span)
        accepted.sort(key=lambda span: span["start"])

        out = []
        cursor = 0
        findings = []
        for span in accepted:
            if span["start"] < cursor:
                continue
            raw = text[span["start"] : span["end"]]
            token = self.pseudonymizer.token_for(span["type"], raw)
            out.append(text[cursor : span["start"]])
            out.append(token)
            findings.append({"type": span["type"], "token": token, "via": span.get("via", "rule")})
            cursor = span["end"]
        out.append(text[cursor:])
        return "".join(out), findings


def locate_span(text, span, range_start, range_end):
    candidates = []
    needle = span.get("text", "")
    if not needle or len(needle) < 2 or len(needle) > 100:
        return candidates
    redaction_type = span.get("type") if span.get("type") in TYPE_PRIORITIES else "OTHER"
    priority = TYPE_PRIORITIES.get(redaction_type, TYPE_PRIORITIES["OTHER"])
    haystack = text[range_start:range_end]

    def push(relative):
        if len(candidates) >= 20:
            return
        start = range_start + relative
        if start < range_start or start + len(needle) > range_end:
            return
        if any(candidate["start"] == start for candidate in candidates):
            return
        candidates.append(
            {
                "type": redaction_type,
                "priority": priority,
                "start": start,
                "end": start + len(needle),
                "value": needle,
                "via": "judge",
            }
        )

    index = haystack.find(needle)
    while index != -1:
        push(index)
        index = haystack.find(needle, index + len(needle))
    if not candidates:
        lowered = haystack.lower()
        lowered_needle = needle.lower()
        index = lowered.find(lowered_needle)
        while index != -1:
            push(index)
            index = lowered.find(lowered_needle, index + len(needle))
    return candidates
