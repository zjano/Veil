/**
 * Veil redaction pipeline: structural detectors + optional LLM judge.
 *
 * One text goes through:
 *   1. deterministic detectors (never sends anything anywhere);
 *   2. prose extraction (code fences / inline code are skipped);
 *   3. one batched judge request per redaction pass;
 *   4. overlap resolution and keyed placeholders.
 *
 * Everything is fail-open: if the judge is unreachable or slow, the rule layer
 * still redacts and the turn continues.
 */

import { createHash, randomBytes } from "node:crypto";
import { compileCustomRules, findPii, isAllowlisted, normalizeAllowlist, TYPE_PRIORITIES } from "./detectors.mjs";
import { Pseudonymizer, loadOrCreateKey, placeholderRanges } from "./pseudonym.mjs";

const JUDGE_SYSTEM_PROMPT = `你是 "Veil" 的敏感信息审查器。你的唯一任务是找出文本中不应原样发送给第三方大模型的身份敏感信息。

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
没有发现时输出 {"segments":[]}`;

const JUDGE_TYPES = new Set(["PERSON", "USERNAME", "ADDRESS", "ID_NUMBER", "OTHER"]);
const TYPE_ALIASES = new Map([
  ["IP", "IPV4"],
  ["IPADDRESS", "IPV4"],
  ["EMAIL", "EMAIL"],
  ["PHONE", "PHONE"],
  ["PASSWORD", "PASSWORD"],
  ["SECRET", "SECRET"],
  ["ID_CARD", "ID_CARD"],
  ["DOMAIN", "DOMAIN"],
]);

/** @param {string} text */
export function hashText(text) {
  return createHash("sha256").update(text).digest("hex");
}

/** @param {string} text */
function codeRanges(text) {
  const ranges = [];
  for (const match of text.matchAll(/```[\s\S]*?```|~~~[\s\S]*?~~~|`[^`\n]+`/g)) {
    ranges.push([match.index ?? 0, (match.index ?? 0) + match[0].length]);
  }
  return ranges;
}

/** @param {Array<[number, number]>} ranges */
function mergeRanges(ranges) {
  const sorted = [...ranges].sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const range of sorted) {
    const last = merged[merged.length - 1];
    if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]);
    else merged.push([...range]);
  }
  return merged;
}

/** @param {string} text @param {boolean} judgeCode */
export function proseRanges(text, judgeCode = false) {
  if (judgeCode) return [[0, text.length]];
  const code = mergeRanges(codeRanges(text));
  const prose = [];
  let cursor = 0;
  for (const [start, end] of code) {
    if (start > cursor) prose.push([cursor, start]);
    cursor = Math.max(cursor, end);
  }
  if (cursor < text.length) prose.push([cursor, text.length]);
  return prose;
}

/** Extract the first balanced JSON object from a model reply. */
export function extractJsonObject(raw) {
  if (typeof raw !== "string") return null;
  const text = raw.replace(/^\s*```(?:json)?/i, "").replace(/```\s*$/, "");
  const start = text.indexOf("{");
  if (start === -1) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < text.length; i += 1) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        try {
          return JSON.parse(text.slice(start, i + 1));
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

export class Judge {
  /**
   * @param {{baseUrl:string, apiKey:string, model:string, timeoutMs:number,
   *          temperature?:number, allowlist:string[], fetchImpl?: Function}} options
   */
  constructor(options) {
    this.baseUrl = String(options.baseUrl ?? "").replace(/\/+$/, "");
    this.apiKey = String(options.apiKey ?? "");
    this.model = String(options.model ?? "");
    this.timeoutMs = Number(options.timeoutMs) || 4000;
    this.temperature = Number.isFinite(options.temperature) ? options.temperature : 0;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.allowlist = Array.isArray(options.allowlist) ? options.allowlist.filter(Boolean).slice(0, 200) : [];
  }

  get ready() {
    return Boolean(this.baseUrl && this.model && typeof this.fetchImpl === "function");
  }

  /** @param {Array<{id:string,text:string}>} segments */
  async judge(segments) {
    if (!this.ready || segments.length === 0) return new Map();
    const allow = this.allowlist.length
      ? `\n\n以下内容已由用户列入白名单，不要报告：${this.allowlist.join("、")}`
      : "";
    const payload = {
      model: this.model,
      temperature: this.temperature,
      max_tokens: 1200,
      messages: [
        { role: "system", content: `${JUDGE_SYSTEM_PROMPT}${allow}` },
        { role: "user", content: JSON.stringify({ segments }) },
      ],
    };

    const response = await this.fetchImpl(`${this.baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(this.apiKey ? { authorization: `Bearer ${this.apiKey}` } : {}),
      },
      body: JSON.stringify(payload),
      signal: typeof AbortSignal?.timeout === "function" ? AbortSignal.timeout(this.timeoutMs) : undefined,
    });

    if (!response.ok) throw new Error(`judge HTTP ${response.status}`);

    const data = await response.json();
    const raw = data?.choices?.[0]?.message?.content ?? data?.message?.content ?? data?.response ?? "";
    const content = Array.isArray(raw)
      ? raw.map((part) => (typeof part === "string" ? part : part?.text ?? "")).join("")
      : raw;
    const parsed = extractJsonObject(content);
    const out = new Map();
    if (!parsed || !Array.isArray(parsed.segments)) return out;

    for (const segment of parsed.segments) {
      if (segment === null || typeof segment !== "object") continue;
      const id = String(segment.id ?? "");
      if (!id || !Array.isArray(segment.spans)) continue;
      const spans = [];
      for (const span of segment.spans) {
        if (span === null || typeof span !== "object") continue;
        const text = typeof span.text === "string" ? span.text.trim() : "";
        if (text.length < 2 || text.length > 100) continue;
        const rawType = String(span.type ?? "OTHER").toUpperCase().replace(/[^A-Z0-9_]/g, "");
        const type = TYPE_ALIASES.get(rawType) ?? (JUDGE_TYPES.has(rawType) ? rawType : "OTHER");
        if (spans.length >= 50) break;
        spans.push({ text, type });
      }
      out.set(id, spans);
    }
    return out;
  }
}

export class Redactor {
  /**
   * @param {{config: object, logger?: object, fetchImpl?: Function, key?: Buffer|string}} options
   */
  constructor(options) {
    this.config = options.config;
    this.logger = options.logger;
    this.resultCache = new Map();
    this.segmentCache = new Map();
    this.judgeFailedAt = 0;
    this.judgeJustFailed = false;
    this.stats = { rules: 0, judge: 0, judgeCalls: 0, judgeFailures: 0 };

    const keyFile = this.config.keyFile;
    this.customRules = compileCustomRules(this.config.customRules, this.logger);
    this.restoreEnabled = this.config.restore?.enabled !== false;
    this.pseudonymizer = new Pseudonymizer({
      reverse: this.restoreEnabled,
      key:
        options.key ??
        (() => {
          try {
            return loadOrCreateKey(keyFile);
          } catch (error) {
            this.logger?.warn?.("[veil] key file unavailable (%s); using a process-only key", error?.code ?? "error");
            return randomBytes(32);
          }
        })(),
    });

    const judgeConfig = this.config.judge ?? {};
    const allowlist = normalizeAllowlist(this.config.allowlist);
    this.judge =
      judgeConfig.enabled !== false && judgeConfig.model
        ? new Judge({
            baseUrl: judgeConfig.baseUrl,
            apiKey: judgeConfig.apiKey,
            model: judgeConfig.model,
            timeoutMs: judgeConfig.timeoutMs,
            temperature: judgeConfig.temperature,
            allowlist: [...allowlist.values, ...allowlist.names, ...allowlist.domains],
            fetchImpl: options.fetchImpl,
          })
        : null;
    this.allowlist = allowlist;
  }

  /** @param {string} text */
  rules(text) {
    return findPii(text, {
      allowlist: this.config.allowlist,
      types: this.config.types,
      extraTlds: this.config.extraTlds,
      customRules: this.customRules,
    });
  }

  /**
   * Restore placeholders issued by this process. The reverse table is
   * memory-only; when `restore.enabled` is false this is a no-op.
   *
   * @param {string} text
   */
  restore(text) {
    if (!this.restoreEnabled) return text;
    return this.pseudonymizer.restore(text);
  }

  /**
   * Redact a batch of strings. Duplicate strings are processed once.
   *
   * @param {string[]} texts
   * @returns {Promise<Map<string, {text:string, findings: Array<{type:string, token:string}>}>>}
   */
  async redactMany(texts) {
    const unique = [...new Set(texts.filter((text) => typeof text === "string" && text.length > 0))];
    /** @type {Map<string, {text:string, findings: Array<{type:string,token:string}>}>} */
    const results = new Map();
    const pending = [];

    for (const text of unique) {
      const cached = this.resultCache.get(hashText(text));
      if (cached) results.set(text, cached);
      else pending.push(text);
    }
    if (pending.length === 0) return results;

    this.judgeJustFailed = false;
    const judgeCandidates = await this.#judgeCandidates(pending);

    for (const text of pending) {
      const spans = [...this.rules(text), ...(judgeCandidates.get(text) ?? [])];
      const { text: redacted, findings } = this.#apply(text, spans);
      if (findings.length > 0) {
        this.stats.rules += findings.filter((finding) => finding.via === "rule").length;
        this.stats.judge += findings.filter((finding) => finding.via === "judge").length;
      }
      const value = {
        text: redacted,
        findings: findings.map(({ type, token }) => ({ type, token })),
      };
      // If the judge was enabled but failed, do not cache the rule-only result:
      // the next pass should retry the judge.
      if (!this.judgeJustFailed) this.resultCache.set(hashText(text), value);
      results.set(text, value);
    }

    this.#trimCaches();
    return results;
  }

  /** @param {string} text */
  async redactText(text) {
    const results = await this.redactMany([text]);
    return results.get(text) ?? { text, findings: [] };
  }

  /** @param {string[]} texts */
  async #judgeCandidates(texts) {
    /** @type {Map<string, Array<{type:string,priority:number,start:number,end:number,value:string}>>} */
    const out = new Map();
    for (const text of texts) out.set(text, []);
    if (!this.judge) return out;

    const judgeConfig = this.config.judge ?? {};
    const retryAfterMs = Number(judgeConfig.retryAfterMs ?? 60000);
    if (this.judgeFailedAt > 0 && Date.now() - this.judgeFailedAt < retryAfterMs) {
      // The judge just failed: stay on the rule layer for a while instead of
      // paying the timeout on every step.
      this.judgeJustFailed = true;
      return out;
    }
    const maxChars = Number(judgeConfig.maxCharsPerText) || 8000;
    const maxSegments = Number(judgeConfig.maxTextsPerCall) || 12;
    const maxCalls = Number(judgeConfig.maxCallsPerStep) || 3;
    const judgeCode = Boolean(judgeConfig.judgeCode);

    /** @type {Array<{id:string,text:string,textIndex:number,start:number,end:number}>} */
    const segments = [];
    const textsWithSegments = [];
    for (let textIndex = 0; textIndex < texts.length; textIndex += 1) {
      const text = texts[textIndex];
      const ranges = proseRanges(text, judgeCode);
      const own = [];
      let budget = maxChars;
      for (const [start, end] of ranges) {
        if (budget <= 0 || segments.length >= maxSegments * maxCalls) break;
        const slice = text.slice(start, Math.min(end, start + budget));
        if (slice.trim().length < 2) continue;
        const id = String(segments.length);
        const segment = { id, text: slice, textIndex, start, end: start + slice.length };
        segments.push(segment);
        own.push(segment);
        budget -= slice.length;
      }
      if (own.length) textsWithSegments.push({ textIndex, text, segments: own });
    }
    if (segments.length === 0) return out;

    let failed = false;
    for (let offset = 0; offset < segments.length; offset += maxSegments) {
      const chunk = segments.slice(offset, offset + maxSegments);
      const request = [];
      for (const segment of chunk) {
        const cached = this.segmentCache.get(hashText(segment.text));
        if (cached) continue;
        request.push(segment);
      }
      if (request.length > 0) {
        try {
          this.stats.judgeCalls += 1;
          const judged = await this.judge.judge(request.map((segment) => ({ id: segment.id, text: segment.text })));
          for (const segment of request) {
            this.segmentCache.set(hashText(segment.text), judged.get(segment.id) ?? []);
          }
        } catch (error) {
          failed = true;
          this.judgeJustFailed = true;
          this.stats.judgeFailures += 1;
          this.judgeFailedAt = Date.now();
          if (Date.now() - (this.lastJudgeLog ?? 0) > 60_000) {
            this.lastJudgeLog = Date.now();
            this.logger?.warn?.(
              "[veil] judge unavailable (%s); rule redaction continues",
              error instanceof Error ? error.message : String(error),
            );
          }
        }
      }
      if (failed) break;
    }

    for (const { textIndex, text, segments: own } of textsWithSegments) {
      const textKey = texts[textIndex];
      for (const segment of own) {
        const spans = this.segmentCache.get(hashText(segment.text)) ?? [];
        for (const span of spans) {
          const candidates = locateSpan(text, span, segment.start, segment.end);
          for (const candidate of candidates) {
            if (this.config.types?.[candidate.type] === false) continue;
            if (isAllowlisted(candidate.type, candidate.value, this.allowlist)) continue;
            out.get(textKey)?.push(candidate);
          }
        }
      }
    }

    return out;
  }

  /** @param {string} text @param {Array<object>} spans */
  #apply(text, spans) {
    const protectedRanges = placeholderRanges(text);
    const usable = spans.filter(
      (span) => !protectedRanges.some(([start, end]) => span.start < end && start < span.end),
    );
    usable.sort(
      (a, b) => a.priority - b.priority || b.end - b.start - (a.end - a.start) || a.start - b.start,
    );
    const accepted = [];
    for (const span of usable) {
      if (!accepted.some((other) => span.start < other.end && other.start < span.end)) accepted.push(span);
    }
    accepted.sort((a, b) => a.start - b.start);

    let out = "";
    let cursor = 0;
    const findings = [];
    for (const span of accepted) {
      if (span.start < cursor) continue;
      const raw = text.slice(span.start, span.end);
      const token = this.pseudonymizer.tokenFor(span.type, raw);
      this.pseudonymizer.markIssued(token);
      out += text.slice(cursor, span.start);
      out += token;
      findings.push({ type: span.type, token, via: span.via ?? "rule" });
      cursor = span.end;
    }
    out += text.slice(cursor);
    return { text: out, findings };
  }

  #trimCaches() {
    if (this.resultCache.size > 1200) this.resultCache.clear();
    if (this.segmentCache.size > 2400) this.segmentCache.clear();
  }
}

/**
 * Find a judge-reported span inside one prose segment and turn it into
 * candidates. Exact case-sensitive match first, then case-insensitive.
 */
function locateSpan(text, span, rangeStart, rangeEnd) {
  const candidates = [];
  const needle = span.text;
  if (!needle || needle.length < 2 || needle.length > 100) return candidates;
  const type = span.type in TYPE_PRIORITIES ? span.type : "OTHER";
  const priority = TYPE_PRIORITIES[type] ?? TYPE_PRIORITIES.OTHER;
  const haystack = text.slice(rangeStart, rangeEnd);
  const push = (rel, length) => {
    const start = rangeStart + rel;
    if (start < rangeStart || start + length > rangeEnd) return;
    if (candidates.length >= 20) return;
    if (candidates.some((candidate) => candidate.start === start)) return;
    candidates.push({ type, priority, start, end: start + length, value: needle, via: "judge" });
  };

  let index = haystack.indexOf(needle);
  while (index !== -1) {
    push(index, needle.length);
    index = haystack.indexOf(needle, index + needle.length);
  }
  if (candidates.length === 0) {
    const lowerHaystack = haystack.toLowerCase();
    const lowerNeedle = needle.toLowerCase();
    let lowerIndex = lowerHaystack.indexOf(lowerNeedle);
    while (lowerIndex !== -1) {
      push(lowerIndex, needle.length);
      lowerIndex = lowerHaystack.indexOf(lowerNeedle, lowerIndex + needle.length);
    }
  }
  return candidates;
}

/**
 * Redact an array of content blocks (`{type:"text", text}`), keeping every
 * non-text block untouched.
 *
 * @param {unknown[]} content
 * @param {Map<string,{text:string,findings:Array}>} results
 */
export function rewriteContent(content, results) {
  let changed = false;
  const findings = [];
  const out = content.map((block) => {
    if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
      const result = results.get(block.text);
      if (result && result.findings.length > 0) {
        changed = true;
        findings.push(...result.findings);
        return { ...block, text: result.text };
      }
    }
    return block;
  });
  return { content: changed ? out : content, findings, changed };
}
