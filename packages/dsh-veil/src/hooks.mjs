/**
 * The three model-facing rewrites for DeepSeek Harness, as pure async
 * functions over the harness's own data shapes.
 *
 * - `system-prompt/assemble`: sections, runtime contexts, string variables.
 * - `agent/pre-step`: every message entering a step (user prompt, snapshots,
 *   workspace instructions, recall, relay, tool-result contexts).
 * - `tools/post-execute`: the tool result content the model reads.
 */

import { rewriteContent } from "./redactor.mjs";
import { activateTurnBypass, clearTurnBypass, stripTurnMarker } from "./turn.mjs";

export const PLUGIN_NAME = "veil";
export const NOTICE_SOURCE_KIND = PLUGIN_NAME;

/** @param {{source?: {kind?: string, plugin?: string}}} message */
export function isOwnMessage(message) {
  const kind = message?.source?.kind;
  return kind === NOTICE_SOURCE_KIND || kind === `plugin:${NOTICE_SOURCE_KIND}`;
}

/** @param {{content?: unknown}} message @param {string[]} out */
function collectMessageTexts(message, out) {
  const content = message?.content;
  if (typeof content === "string") {
    out.push(content);
    return;
  }
  if (!Array.isArray(content)) return;
  for (const block of content) {
    if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
      out.push(block.text);
    }
  }
}

/** @param {{content?: unknown}} message @param {Map<string,{text:string,findings:Array}>} results */
function rewriteMessage(message, results) {
  const content = message?.content;
  if (typeof content === "string") {
    const result = results.get(content);
    if (!result || result.findings.length === 0) return { message, findings: [] };
    return { message: { ...message, content: result.text }, findings: result.findings };
  }
  if (!Array.isArray(content)) return { message, findings: [] };
  const rewritten = rewriteContent(content, results);
  if (!rewritten.changed) return { message, findings: [] };
  return { message: { ...message, content: rewritten.content }, findings: rewritten.findings };
}

/**
 * @param {{kind: string, messages?: unknown[]}} decision
 * @param {import('./redactor.mjs').Redactor} redactor
 */
export async function redactPreStepDecision(decision, redactor) {
  if (decision?.kind === "reject" || !Array.isArray(decision?.messages)) {
    return { decision, findings: [] };
  }
  const scan = stripTurnMarker(decision.messages);
  if (scan.original !== null) activateTurnBypass();
  else clearTurnBypass();
  const skip = scan.original === null ? null : new Set([scan.original, scan.stripped]);

  const texts = [];
  for (const message of scan.messages) {
    if (!isOwnMessage(message)) collectMessageTexts(message, texts);
  }
  const results = await redactor.redactMany(skip ? texts.filter((text) => !skip.has(text)) : texts);
  const findings = [];
  let changed = scan.original !== null;
  const messages = scan.messages.map((message) => {
    if (isOwnMessage(message)) return message;
    const rewritten = rewriteMessage(message, results);
    if (rewritten.findings.length > 0) {
      changed = true;
      findings.push(...rewritten.findings);
    }
    return rewritten.message;
  });
  return { decision: changed ? { ...decision, messages } : decision, findings };
}

/**
 * @param {{sections?: Array<{name:string,text:unknown}>, contexts?: Array<{name:string,text:unknown}>, variables?: Record<string, unknown>}} assembly
 * @param {import('./redactor.mjs').Redactor} redactor
 */
export async function redactAssembly(assembly, redactor) {
  if (assembly === null || typeof assembly !== "object") return { assembly, findings: [] };
  const texts = [];
  for (const entry of [...(assembly.sections ?? []), ...(assembly.contexts ?? [])]) {
    if (typeof entry?.text === "string") texts.push(entry.text);
  }
  if (assembly.variables && typeof assembly.variables === "object") {
    for (const value of Object.values(assembly.variables)) {
      if (typeof value === "string") texts.push(value);
    }
  }
  const results = await redactor.redactMany(texts);
  const findings = [];
  let changed = false;

  const rewriteEntries = (entries) => {
    if (!Array.isArray(entries)) return entries;
    return entries.map((entry) => {
      if (typeof entry?.text !== "string") return entry;
      const result = results.get(entry.text);
      if (!result || result.findings.length === 0) return entry;
      changed = true;
      findings.push(...result.findings);
      return { ...entry, text: result.text };
    });
  };

  const sections = rewriteEntries(assembly.sections);
  const contexts = rewriteEntries(assembly.contexts);
  let variables = assembly.variables;
  if (variables && typeof variables === "object") {
    variables = Object.fromEntries(
      Object.entries(variables).map(([name, value]) => {
        if (typeof value !== "string") return [name, value];
        const result = results.get(value);
        if (!result || result.findings.length === 0) return [name, value];
        changed = true;
        findings.push(...result.findings);
        return [name, result.text];
      }),
    );
  }
  if (!changed) return { assembly, findings };
  return { assembly: { ...assembly, sections, contexts, variables }, findings };
}

/**
 * @param {{kind:string, content?:unknown[], feedback?:unknown[], value?:unknown, additionalContexts?:unknown[]}} decision
 * @param {{content?:unknown[]}} result
 * @param {import('./redactor.mjs').Redactor} redactor
 */
export async function redactPostExecuteDecision(decision, result, redactor) {
  const texts = [];
  const contentFields = [];
  if (decision?.kind === "block") contentFields.push(["feedback", decision.feedback]);
  else if (decision?.kind === "accept" && !Object.hasOwn(decision, "value")) {
    contentFields.push(["content", Object.hasOwn(decision, "content") ? decision.content : result?.content]);
  }
  for (const [, content] of contentFields) {
    if (Array.isArray(content)) {
      for (const block of content) {
        if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
          texts.push(block.text);
        }
      }
    }
  }
  if (Array.isArray(decision?.additionalContexts)) {
    for (const message of decision.additionalContexts) collectMessageTexts(message, texts);
  }

  const results = await redactor.redactMany(texts);
  const findings = [];
  let out = decision;

  for (const [field, content] of contentFields) {
    if (!Array.isArray(content)) continue;
    const rewritten = rewriteContent(content, results);
    if (rewritten.changed) {
      findings.push(...rewritten.findings);
      out = { ...out, [field]: rewritten.content };
    }
  }

  if (Array.isArray(decision?.additionalContexts)) {
    let changed = false;
    const additionalContexts = decision.additionalContexts.map((message) => {
      const rewritten = rewriteMessage(message, results);
      if (rewritten.findings.length > 0) {
        changed = true;
        findings.push(...rewritten.findings);
      }
      return rewritten.message;
    });
    if (changed) out = { ...out, additionalContexts };
  }
  return { decision: out, findings };
}

/** Human-readable, value-free account of what was replaced on one step. */
export function renderNotice(findings) {
  const counts = new Map();
  for (const finding of findings) counts.set(finding.type, (counts.get(finding.type) ?? 0) + 1);
  const detail = [...counts.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([type, count]) => `${count} ${type}`)
    .join(", ");
  return `Veil：本步已有 ${findings.length} 项敏感信息替换为占位符（${detail}）。占位符不会还原，请按占位符理解内容。`;
}
