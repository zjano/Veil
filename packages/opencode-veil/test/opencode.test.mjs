import test from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_CONFIG, deepMerge } from "../src/config.mjs";
import { Redactor } from "../src/redactor.mjs";
import { redactSessionEvent, redactToolAfterEvent } from "../src/opencode.mjs";

const KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

function makeRedactor() {
  const config = deepMerge(DEFAULT_CONFIG, {
    keyFile: "",
    judge: { enabled: true, baseUrl: "http://judge.local/v1", model: "fake", retryAfterMs: 0 },
  });
  return new Redactor({
    config,
    key: KEY,
    fetchImpl: async (_url, init) => {
      const payload = JSON.parse(JSON.parse(init.body).messages[1].content);
      const segments = payload.segments.map((segment) => ({
        id: segment.id,
        spans: segment.text.includes("张三") ? [{ text: "张三", type: "PERSON" }] : [],
      }));
      return { ok: true, json: async () => ({ choices: [{ message: { content: JSON.stringify({ segments }) } }] }) };
    },
  });
}

test("rewrites system and message text without touching tool-call input", async () => {
  const userMessage = { role: "user", content: [{ type: "text", text: "手机 13800138000" }] };
  const event = {
    sessionID: "s1",
    system: [{ type: "text", text: "owner 张三, server 10.1.2.3" }],
    messages: [
      userMessage,
      { role: "tool", content: [{ type: "tool-result", result: { type: "text", value: "密码 P@ssw0rd!" } }] },
      {
        role: "assistant",
        content: [
          { type: "text", text: "ok" },
          { type: "tool-call", id: "t1", name: "read", input: { path: "/home/zhangsan" } },
        ],
      },
    ],
  };

  const findings = await redactSessionEvent(event, makeRedactor());

  assert.match(event.system[0].text, /\[\[PERSON_[0-9a-f]{8}\]\]/);
  assert.match(event.system[0].text, /\[\[IPV4_[0-9a-f]{8}\]\]/);
  assert.match(event.messages[0].content[0].text, /\[\[PHONE_[0-9a-f]{8}\]\]/);
  assert.match(event.messages[1].content[0].result.value, /\[\[PASSWORD_[0-9a-f]{8}\]\]/);
  assert.equal(event.messages[2].content[1].input.path, "/home/zhangsan");
  assert.equal(userMessage.content[0].text, "手机 13800138000", "persisted message must not be mutated");
  assert.notEqual(event.messages[0], userMessage);
  assert.ok(findings.length >= 4);
});

test("rewrites a completed tool result (content and output)", async () => {
  const event = {
    status: "completed",
    result: {
      content: [{ type: "text", text: "server 10.1.2.3" }],
      output: { owner: "张三", count: 1 },
    },
  };
  const findings = await redactToolAfterEvent(event, makeRedactor());
  assert.match(event.result.content[0].text, /\[\[IPV4_[0-9a-f]{8}\]\]/);
  assert.match(event.result.output.owner, /\[\[PERSON_[0-9a-f]{8}\]\]/);
  assert.equal(event.result.output.count, 1);
  assert.ok(findings.length >= 2);
});

test("rewrites a tool error message", async () => {
  const event = { status: "error", error: { message: "connect 10.1.2.3 failed" } };
  await redactToolAfterEvent(event, makeRedactor());
  assert.match(event.error.message, /\[\[IPV4_[0-9a-f]{8}\]\]/);
});
