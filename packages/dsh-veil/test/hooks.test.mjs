import test from "node:test";
import assert from "node:assert/strict";
import {
  isOwnMessage,
  redactAssembly,
  redactPostExecuteDecision,
  redactPreStepDecision,
  renderNotice,
} from "../src/hooks.mjs";

const TOKEN = "[[PERSON_12345678]]";
const IP_TOKEN = "[[IPV4_12345678]]";

/** A deterministic stand-in for Redactor. */
const stubRedactor = {
  async redactMany(texts) {
    const results = new Map();
    for (const text of texts) {
      let out = text.replaceAll("张三", TOKEN).replaceAll("10.0.0.1", IP_TOKEN);
      const findings = [];
      if (out !== text) {
        if (text.includes("张三")) findings.push({ type: "PERSON", token: TOKEN });
        if (text.includes("10.0.0.1")) findings.push({ type: "IPV4", token: IP_TOKEN });
      }
      results.set(text, { text: out, findings });
    }
    return results;
  },
};

test("rewrites every message entering a step", async () => {
  const decision = {
    kind: "continue",
    messages: [
      { role: "user", content: "我是张三，服务器 10.0.0.1" },
      { role: "user", content: [{ type: "text", text: "张三 的笔记" }, { type: "image", id: "x" }] },
      { role: "user", content: [{ type: "text", text: "我的占位符 [[PERSON_12345678]]" }], source: { kind: "veil" } },
    ],
  };
  const { decision: out, findings } = await redactPreStepDecision(decision, stubRedactor);
  assert.equal(out.messages[0].content, `我是${TOKEN}，服务器 ${IP_TOKEN}`);
  assert.equal(out.messages[1].content[0].text, `${TOKEN} 的笔记`);
  assert.deepEqual(out.messages[1].content[1], { type: "image", id: "x" });
  assert.equal(out.messages[2].content[0].text, "我的占位符 [[PERSON_12345678]]");
  assert.equal(findings.length, 3);
  assert.equal(isOwnMessage(out.messages[2]), true);
});

test("rewrites system prompt sections, contexts and variables", async () => {
  const assembly = {
    sections: [{ name: "workspace", text: "owner 张三" }],
    contexts: [{ name: "runtime", text: "host 10.0.0.1" }],
    variables: { owner: "张三", project: "veil" },
  };
  const { assembly: out, findings } = await redactAssembly(assembly, stubRedactor);
  assert.equal(out.sections[0].text, `owner ${TOKEN}`);
  assert.equal(out.contexts[0].text, `host ${IP_TOKEN}`);
  assert.equal(out.variables.owner, TOKEN);
  assert.equal(out.variables.project, "veil");
  assert.equal(findings.length, 3);
});

test("rewrites tool result content and block feedback", async () => {
  const result = { content: [{ type: "text", text: "host=10.0.0.1" }] };
  const accept = { kind: "accept" };
  const { decision } = await redactPostExecuteDecision(accept, result, stubRedactor);
  assert.equal(decision.content[0].text, `host=${IP_TOKEN}`);

  const block = { kind: "block", feedback: [{ type: "text", text: "张三 is blocked" }] };
  const blocked = await redactPostExecuteDecision(block, result, stubRedactor);
  assert.equal(blocked.decision.feedback[0].text, `${TOKEN} is blocked`);
});

test("does not replace a downstream decision that already replaced the value", async () => {
  const decision = { kind: "accept", value: { ok: true }, content: [{ type: "text", text: "张三" }] };
  const { decision: out } = await redactPostExecuteDecision(decision, { content: [] }, stubRedactor);
  assert.equal(out.content[0].text, "张三");
});

test("notice only carries types and counts", () => {
  const notice = renderNotice([
    { type: "PERSON", token: TOKEN },
    { type: "PERSON", token: "[[PERSON_87654321]]" },
    { type: "IPV4", token: IP_TOKEN },
  ]);
  assert.match(notice, /3 项/);
  assert.match(notice, /2 PERSON/);
  assert.doesNotMatch(notice, /张三|10\.0\.0\.1|12345678/);
});
