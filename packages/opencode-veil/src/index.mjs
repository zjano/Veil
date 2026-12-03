import { Plugin } from "@opencode/plugin";
import { isBypassed } from "./bypass.mjs";
import { loadConfig } from "./config.mjs";
import { Redactor } from "./redactor.mjs";
import { redactSessionEvent, redactToolAfterEvent } from "./opencode.mjs";

export default Plugin.define({
  id: "veil",
  async setup(ctx) {
    const config = loadConfig();
    if (config.__loadError) {
      console.warn("[veil] cannot read %s: %s", config.__configPath, config.__loadError);
    }
    if (!config.enabled) {
      console.info("[veil] disabled by %s", config.__configPath);
      return;
    }

    const redactor = new Redactor({ config });
    if (config.judge?.enabled !== false && !config.judge?.model) {
      console.warn("[veil] judge.model is empty; rule-based redaction only (%s)", config.__configPath);
    }
    if (isBypassed()) {
      console.warn("[veil] bypass is active: messages are sent unredacted");
    }

    const sessionHandler = async (event) => {
      if (isBypassed()) return;
      try {
        const findings = await redactSessionEvent(event, redactor);
        if (findings.length > 0 && config.debug) {
          console.info("[veil] session request redacted (%d item(s))", findings.length);
        }
      } catch (error) {
        // Fail open: log and let the provider request continue unchanged.
        console.warn("[veil] session redaction failed; request left unchanged: %s", error?.message ?? error);
      }
    };

    // `context` covers the agent loop; the other three cover compaction,
    // standalone generation, and session-title requests.
    for (const kind of ["context", "compaction", "generate", "title"]) {
      try {
        await ctx.session.hook(kind, sessionHandler);
      } catch (error) {
        console.warn("[veil] cannot register session.%s hook: %s", kind, error?.message ?? error);
      }
    }

    try {
      await ctx.tool.hook("execute.after", async (event) => {
        if (isBypassed()) return;
        try {
          const findings = await redactToolAfterEvent(event, redactor);
          if (findings.length > 0 && config.debug) {
            console.info("[veil] tool result redacted (%d item(s))", findings.length);
          }
        } catch (error) {
          console.warn("[veil] tool result redaction failed: %s", error?.message ?? error);
        }
      });
    } catch (error) {
      console.warn("[veil] cannot register tool.execute.after hook: %s", error?.message ?? error);
    }
  },
});
