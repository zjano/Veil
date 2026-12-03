/**
 * Cordis entry point for the dsh Veil plugin.
 *
 * Mount it as a bundle (see cordis.patch.yml) or add the row manually:
 *
 *   - id: veil
 *     name: dsh-veil
 *     config:
 *       enabled: true
 */

import z from "@deepseek-ai/schemastery";
import { createUserMessage } from "@deepseek-ai/dsh-llm";
import { isBypassed } from "./bypass.mjs";
import { loadConfig } from "./config.mjs";
import { Redactor } from "./redactor.mjs";
import {
  NOTICE_SOURCE_KIND,
  redactAssembly,
  redactPostExecuteDecision,
  redactPreStepDecision,
  renderNotice,
} from "./hooks.mjs";

export { renderNotice } from "./hooks.mjs";
export const name = "veil";

/** Schemastery schema for this plugin's `config:` block. */
export const Config = z.object({
  enabled: z.boolean().default(true),
  notify: z.boolean().default(true),
  debug: z.boolean().default(false),
  systemPrompt: z.boolean().default(true),
  toolResults: z.boolean().default(true),
  configFile: z.string().default(""),
  keyFile: z.string().default(""),
  judgeBaseUrl: z.string().default(""),
  judgeApiKey: z.string().default(""),
  judgeModel: z.string().default(""),
  judgeTimeoutMs: z.number().default(0),
});

/** @param {object} config */
function inlineOverrides(config) {
  const out = {};
  const take = (source, target, transform = (value) => value) => {
    const value = source;
    if (value === undefined || value === null || value === "") return;
    target(out, transform(value));
  };
  take(config.enabled, (o, v) => (o.enabled = v));
  take(config.notify, (o, v) => (o.notify = v));
  take(config.debug, (o, v) => (o.debug = v));
  take(config.systemPrompt, (o, v) => (o.systemPrompt = v));
  take(config.toolResults, (o, v) => (o.toolResults = v));
  take(config.keyFile, (o, v) => (o.keyFile = v));
  take(config.judgeBaseUrl, (o, v) => (o.judge = { ...(o.judge ?? {}), baseUrl: v }));
  take(config.judgeApiKey, (o, v) => (o.judge = { ...(o.judge ?? {}), apiKey: v }));
  take(config.judgeModel, (o, v) => (o.judge = { ...(o.judge ?? {}), model: v }));
  take(config.judgeTimeoutMs, (o, v) => (o.judge = { ...(o.judge ?? {}), timeoutMs: v }), (v) =>
    Number(v) > 0 ? Number(v) : undefined,
  );
  return out;
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {Partial<typeof Config>} [config]
 */
export function apply(ctx, config = {}) {
  const settings = loadConfig({
    configFile: config.configFile,
    overrides: inlineOverrides(config),
  });
  const log = (...args) => {
    if (settings.debug) ctx.logger?.info?.(...args);
  };

  if (settings.__loadError) {
    ctx.logger?.warn?.("[veil] cannot read %s: %s", settings.__configPath, settings.__loadError);
  }
  log("[veil] loaded (config: %s)", settings.__configPath);

  if (!settings.enabled) {
    log("[veil] disabled");
    return;
  }
  if (isBypassed()) {
    ctx.logger?.warn?.("[veil] bypass is active: messages are sent unredacted");
  }

  const redactor = new Redactor({ config: settings, logger: ctx.logger });
  if (settings.judge?.enabled !== false && !settings.judge?.model) {
    ctx.logger?.warn?.(
      "[veil] judge.model is empty; rule-based redaction only. Set judge.model in %s.",
      settings.__configPath,
    );
  }

  if (settings.systemPrompt) {
    ctx.on(
      "system-prompt/assemble",
      async (_assembly, _context, next) => {
        if (isBypassed()) return next();
        const assembled = await next();
        const { assembly, findings } = await redactAssembly(assembled, redactor);
        if (findings.length > 0) log("[veil] system prompt: %d item(s)", findings.length);
        return assembly;
      },
      { prepend: true },
    );
  }

  if (settings.toolResults) {
    ctx.on(
      "tools/post-execute",
      async (exec, toolResult, next) => {
        if (isBypassed()) return next();
        const decision = await next();
        const { decision: rewritten, findings } = await redactPostExecuteDecision(
          decision,
          toolResult,
          redactor,
        );
        if (findings.length > 0) log("[veil] tool %s: %d item(s)", exec?.name, findings.length);
        return rewritten;
      },
      { prepend: true },
    );
  }

  ctx.on(
    "agent/pre-step",
    async ({ signal, step }, next) => {
      if (isBypassed()) return next();
      const original = await next();
      const { decision, findings } = await redactPreStepDecision(original, redactor);
      if (findings.length === 0) return decision;
      log("[veil] shielded %d item(s) on step %d", findings.length, step);

      if (!settings.notify || signal?.aborted || decision?.kind === "reject") return decision;
      const summary = renderNotice(findings);
      return {
        ...decision,
        messages: [
          ...decision.messages,
          createUserMessage({
            content: [{ type: "text", text: summary }],
            source: { kind: NOTICE_SOURCE_KIND, form: "notice", summary },
          }),
        ],
      };
    },
    { prepend: true },
  );
}
