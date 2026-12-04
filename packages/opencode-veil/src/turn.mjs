/**
 * Turn-scoped bypass for the `!!!` message prefix.
 *
 * A user message that starts with `!!!` exempts that message and the tool
 * results produced while the turn is active. Other messages (history, system
 * prompt) are still redacted. The state is process-wide because OpenCode's
 * session hook does not expose a stable per-turn id; a new user message
 * without the marker clears it.
 */

export const BYPASS_PREFIX = "!!!";
export const TURN_TTL_MS = 2 * 60 * 60 * 1000;

let until = 0;

export function activateTurnBypass(ttl = TURN_TTL_MS) {
  until = Math.max(until, Date.now() + Math.max(1, Number(ttl) || 0));
}

export function isTurnBypassed() {
  return Date.now() < until;
}

export function clearTurnBypass() {
  until = 0;
}

function stripMarker(text) {
  if (typeof text !== "string" || !text) return null;
  const leading = text.match(/^\s*/)?.[0] ?? "";
  const body = text.slice(leading.length);
  if (!body.startsWith(BYPASS_PREFIX)) return null;
  let rest = body.slice(BYPASS_PREFIX.length);
  if (rest.startsWith(" ") || rest.startsWith("\t")) rest = rest.slice(1);
  return leading + rest;
}

/**
 * @param {unknown[]} messages
 * @returns {{messages: unknown[], original: string|null, stripped: string|null, sawUserText: boolean}}
 */
export function stripTurnMarker(messages) {
  if (!Array.isArray(messages)) return { messages, original: null, stripped: null, sawUserText: false };
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    const message = messages[index];
    if (!message || typeof message !== "object" || message.role !== "user") continue;
    const content = message.content;
    if (typeof content === "string") {
      const stripped = stripMarker(content);
      if (stripped === null) return { messages, original: null, stripped: null, sawUserText: true };
      const next = messages.slice();
      next[index] = { ...message, content: stripped };
      return { messages: next, original: content, stripped, sawUserText: true };
    }
    if (!Array.isArray(content)) continue;
    if (
      content.some(
        (part) =>
          part &&
          typeof part === "object" &&
          (part.type === "tool-result" || part.type === "tool_result" || part.type === "function_call_output"),
      )
    ) {
      continue;
    }
    for (let block = 0; block < content.length; block += 1) {
      const part = content[block];
      if (!part || typeof part !== "object" || part.type !== "text" || typeof part.text !== "string") continue;
      const stripped = stripMarker(part.text);
      if (stripped === null) return { messages, original: null, stripped: null, sawUserText: true };
      const nextContent = content.slice();
      nextContent[block] = { ...part, text: stripped };
      const next = messages.slice();
      next[index] = { ...message, content: nextContent };
      return { messages: next, original: part.text, stripped, sawUserText: true };
    }
    // A user message with only tool-result blocks (Anthropic shape) is not a
    // user instruction; keep looking earlier in the turn.
  }
  return { messages, original: null, stripped: null, sawUserText: false };
}
