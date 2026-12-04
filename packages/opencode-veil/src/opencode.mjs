/**
 * OpenCode V2 request rewriting.
 *
 * The `context` / `compaction` / `generate` / `title` session hooks receive the
 * exact `system` and `messages` arrays that will be sent to the provider. We
 * clone the model-facing text parts and replace detected values with Veil
 * placeholders, leaving persisted history untouched.
 *
 * `tool.execute.after` is handled as an early pass on the tool result; the
 * session hook remains the guarantee because it runs before every dispatch.
 */

import { activateTurnBypass, clearTurnBypass, stripTurnMarker } from "./turn.mjs";

/** @param {unknown} value @param {string[]} out */
function collectDeepStrings(value, out) {
  if (typeof value === "string") {
    if (value) out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectDeepStrings(item, out);
    return;
  }
  if (value && typeof value === "object") {
    for (const item of Object.values(value)) collectDeepStrings(item, out);
  }
}

/** @param {unknown} system @param {string[]} out */
function collectSystemTexts(system, out) {
  if (!Array.isArray(system)) return;
  for (const part of system) {
    if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
      out.push(part.text);
    }
  }
}

/** @param {unknown} result @param {string[]} out */
function collectToolResultValueTexts(result, out) {
  if (!result || typeof result !== "object") return;
  if (result.type === "content" && Array.isArray(result.value)) {
    for (const part of result.value) {
      if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
        out.push(part.text);
      }
    }
    return;
  }
  collectDeepStrings(result.value, out);
}

/** @param {unknown} message @param {string[]} out */
function collectMessageTexts(message, out) {
  if (!message || typeof message !== "object") return;
  const content = message.content;
  if (typeof content === "string") {
    if (content) out.push(content);
    return;
  }
  if (!Array.isArray(content)) return;
  for (const part of content) {
    if (!part || typeof part !== "object") continue;
    if (part.type === "text" && typeof part.text === "string") {
      out.push(part.text);
    } else if (part.type === "tool-result" && part.result) {
      collectToolResultValueTexts(part.result, out);
    }
  }
}

/** @param {unknown} value @param {Map<string,{text:string,findings:Array}>} results @param {Array} findings */
function rewriteDeepStrings(value, results, findings) {
  if (typeof value === "string") {
    const result = results.get(value);
    if (!result || result.findings.length === 0) return value;
    findings.push(...result.findings);
    return result.text;
  }
  if (Array.isArray(value)) return value.map((item) => rewriteDeepStrings(item, results, findings));
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      out[key] = rewriteDeepStrings(item, results, findings);
    }
    return out;
  }
  return value;
}

/** @param {object} result @param {Map} results @param {Array} findings */
function rewriteToolResultValue(result, results, findings) {
  if (result.type === "content" && Array.isArray(result.value)) {
    let changed = false;
    const value = result.value.map((part) => {
      if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
        const rewritten = results.get(part.text);
        if (rewritten && rewritten.findings.length > 0) {
          changed = true;
          findings.push(...rewritten.findings);
          return { ...part, text: rewritten.text };
        }
      }
      return part;
    });
    return changed ? { ...result, value } : result;
  }
  if (typeof result.value === "string") {
    const rewritten = results.get(result.value);
    if (!rewritten || rewritten.findings.length === 0) return result;
    findings.push(...rewritten.findings);
    return { ...result, value: rewritten.text };
  }
  if (result.value && typeof result.value === "object") {
    const before = findings.length;
    const value = rewriteDeepStrings(result.value, results, findings);
    if (findings.length === before) return result;
    return { ...result, value };
  }
  return result;
}

/** @param {object} message @param {Map} results */
function rewriteMessage(message, results) {
  const findings = [];
  const content = message.content;
  if (typeof content === "string") {
    const rewritten = results.get(content);
    if (!rewritten || rewritten.findings.length === 0) return { message, findings: [] };
    return { message: { ...message, content: rewritten.text }, findings: rewritten.findings };
  }
  if (!Array.isArray(content)) return { message, findings: [] };

  let changed = false;
  const out = content.map((part) => {
    if (!part || typeof part !== "object") return part;
    if (part.type === "text" && typeof part.text === "string") {
      const rewritten = results.get(part.text);
      if (rewritten && rewritten.findings.length > 0) {
        changed = true;
        findings.push(...rewritten.findings);
        return { ...part, text: rewritten.text };
      }
    } else if (part.type === "tool-result" && part.result) {
      const rewritten = rewriteToolResultValue(part.result, results, findings);
      if (rewritten !== part.result) {
        changed = true;
        return { ...part, result: rewritten };
      }
    }
    return part;
  });
  return changed ? { message: { ...message, content: out }, findings } : { message, findings: [] };
}

/**
 * Rewrite one session hook event in place (with cloned message objects).
 * @param {{system?:unknown[], messages?:unknown[]}} event
 * @param {import('./redactor.mjs').Redactor} redactor
 */
export async function redactSessionEvent(event, redactor) {
  if (!event || typeof event !== "object") return [];
  const scan = stripTurnMarker(event.messages);
  if (scan.original !== null) activateTurnBypass();
  else if (scan.sawUserText) clearTurnBypass();
  const skip = scan.original === null ? null : new Set([scan.original, scan.stripped]);

  const texts = [];
  collectSystemTexts(event.system, texts);
  if (Array.isArray(scan.messages)) {
    for (const message of scan.messages) collectMessageTexts(message, texts);
  }
  const filtered = skip ? texts.filter((text) => !skip.has(text)) : texts;
  if (filtered.length === 0) {
    if (Array.isArray(scan.messages) && scan.messages !== event.messages) event.messages = scan.messages;
    return [];
  }
  const results = await redactor.redactMany(filtered);

  const findings = [];
  if (Array.isArray(event.system)) {
    let changed = false;
    const system = event.system.map((part) => {
      if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
        const rewritten = results.get(part.text);
        if (rewritten && rewritten.findings.length > 0) {
          changed = true;
          findings.push(...rewritten.findings);
          return { ...part, text: rewritten.text };
        }
      }
      return part;
    });
    if (changed) event.system = system;
  }

  if (Array.isArray(scan.messages)) {
    let changed = scan.original !== null;
    const messages = scan.messages.map((message) => {
      const rewritten = rewriteMessage(message, results);
      if (rewritten.findings.length > 0) {
        changed = true;
        findings.push(...rewritten.findings);
      }
      return rewritten.message;
    });
    if (changed) event.messages = messages;
  }
  return findings;
}

/** @param {unknown} result @param {string[]} out */
function collectToolResultTexts(result, out) {
  if (!result || typeof result !== "object") return;
  if (typeof result.content === "string") out.push(result.content);
  else if (Array.isArray(result.content)) {
    for (const part of result.content) {
      if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
        out.push(part.text);
      }
    }
  }
  if (result.output !== undefined) collectDeepStrings(result.output, out);
}

/** @param {object} result @param {Map} results @param {Array} findings */
function rewriteToolResult(result, results, findings) {
  let out = result;
  if (typeof result.content === "string") {
    const rewritten = results.get(result.content);
    if (rewritten && rewritten.findings.length > 0) {
      findings.push(...rewritten.findings);
      out = { ...out, content: rewritten.text };
    }
  } else if (Array.isArray(result.content)) {
    let changed = false;
    const content = result.content.map((part) => {
      if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
        const rewritten = results.get(part.text);
        if (rewritten && rewritten.findings.length > 0) {
          changed = true;
          findings.push(...rewritten.findings);
          return { ...part, text: rewritten.text };
        }
      }
      return part;
    });
    if (changed) out = { ...out, content };
  }
  if (result.output !== undefined) {
    const before = findings.length;
    const output = rewriteDeepStrings(result.output, results, findings);
    if (findings.length > before) out = { ...out, output };
  }
  return out;
}

/**
 * Redact a `tool.execute.after` event result/error in place.
 * @param {{status?:string,result?:object,error?:object}} event
 * @param {import('./redactor.mjs').Redactor} redactor
 */
export async function redactToolAfterEvent(event, redactor) {
  if (!event || typeof event !== "object") return [];
  const texts = [];
  if (event.status === "completed" && event.result) {
    collectToolResultTexts(event.result, texts);
  } else if (event.status === "error" && event.error) {
    if (typeof event.error.message === "string") texts.push(event.error.message);
    if (event.error.error !== undefined) collectDeepStrings(event.error.error, texts);
  }
  if (texts.length === 0) return [];
  const results = await redactor.redactMany(texts);
  const findings = [];

  if (event.status === "completed" && event.result) {
    const rewritten = rewriteToolResult(event.result, results, findings);
    if (rewritten !== event.result) event.result = rewritten;
  } else if (event.status === "error" && event.error) {
    let out = event.error;
    if (typeof event.error.message === "string") {
      const rewritten = results.get(event.error.message);
      if (rewritten && rewritten.findings.length > 0) {
        findings.push(...rewritten.findings);
        out = { ...out, message: rewritten.text };
      }
    }
    if (event.error.error !== undefined) {
      const error = rewriteDeepStrings(event.error.error, results, findings);
      if (error !== event.error.error) out = { ...out, error };
    }
    if (out !== event.error) event.error = out;
  }
  return findings;
}
