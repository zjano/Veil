import test from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_CONFIG, deepMerge } from "../src/config.mjs";
import { Redactor } from "../src/redactor.mjs";

const KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/** A fake OpenAI-compatible endpoint that flags the name 张三 in prose. */
function fakeJudge({ fail = false } = {}) {
  const calls = [];
  const fetchImpl = async (_url, init) => {
    calls.push(JSON.parse(init.body));
    if (fail) throw new Error("connection refused");
    const payload = JSON.parse(JSON.parse(init.body).messages[1].content);
    const segments = payload.segments.map((segment) => ({
      id: segment.id,
      spans: segment.text.includes("张三") ? [{ text: "张三", type: "PERSON" }] : [],
    }));
    return {
      ok: true,
      json: async () => ({
        choices: [{ message: { content: JSON.stringify({ segments }) } }],
      }),
    };
  };
  return { calls, fetchImpl };
}

function makeRedactor({ fetchImpl, allowlist, key = KEY, retryAfterMs = 60000 } = {}) {
  const config = deepMerge(DEFAULT_CONFIG, {
    keyFile: "",
    judge: { enabled: true, baseUrl: "http://judge.local/v1", model: "fake", timeoutMs: 500, retryAfterMs },
    ...(allowlist ? { allowlist } : {}),
  });
  return new Redactor({ config, key, fetchImpl });
}

test("rules and judge redact into stable placeholders", async () => {
  const { fetchImpl, calls } = fakeJudge();
  const text = "联系 张三，手机 13800138000，服务器 10.1.2.3，邮箱 zhangsan@corp.example.com，密码 P@ssw0rd!";
  const redactor = makeRedactor({ fetchImpl });
  const result = await redactor.redactText(text);

  assert.equal(calls.length, 1);
  assert.doesNotMatch(result.text, /张三|13800138000|10\.1\.2\.3|zhangsan@|P@ssw0rd/);
  assert.match(result.text, /\[\[PERSON_[0-9a-f]{8}\]\]/);
  assert.match(result.text, /\[\[PHONE_[0-9a-f]{8}\]\]/);
  assert.match(result.text, /\[\[IPV4_[0-9a-f]{8}\]\]/);
  assert.match(result.text, /\[\[EMAIL_[0-9a-f]{8}\]\]/);
  assert.match(result.text, /\[\[PASSWORD_[0-9a-f]{8}\]\]/);

  const types = result.findings.map((finding) => finding.type).sort();
  assert.deepEqual(types, ["EMAIL", "IPV4", "PASSWORD", "PERSON", "PHONE"]);

  const again = await makeRedactor({ fetchImpl }).redactText(text);
  assert.equal(again.text, result.text, "same key must produce the same placeholders");
});

test("works with no judge model configured", async () => {
  let called = false;
  const config = deepMerge(DEFAULT_CONFIG, {
    keyFile: "",
    judge: { enabled: true, model: "" },
  });
  const redactor = new Redactor({
    config,
    key: KEY,
    fetchImpl: async () => {
      called = true;
      throw new Error("the judge must not be called");
    },
  });
  const result = await redactor.redactText("手机 13800138000，密码 P@ssw0rd!");
  assert.match(result.text, /\[\[PHONE_[0-9a-f]{8}\]\]/);
  assert.match(result.text, /\[\[PASSWORD_[0-9a-f]{8}\]\]/);
  assert.equal(called, false);
});

test("is idempotent and never re-detects placeholders", async () => {
  const { fetchImpl } = fakeJudge();
  const redactor = makeRedactor({ fetchImpl });
  const first = await redactor.redactText("手机 13800138000，姓名：张三");
  const second = await redactor.redactText(first.text);
  assert.equal(second.text, first.text);
  assert.deepEqual(second.findings, []);
});

test("code fences are left to the rule layer", async () => {
  const { fetchImpl, calls } = fakeJudge();
  const text = "```\nconst 张三 = 1;\n```\n正文里的 张三";
  const redactor = makeRedactor({ fetchImpl });
  const result = await redactor.redactText(text);

  assert.match(result.text, /const 张三 = 1;/);
  assert.match(result.text, /正文里的 \[\[PERSON_[0-9a-f]{8}\]\]/);
  const judged = JSON.parse(calls[0].messages[1].content).segments.map((segment) => segment.text);
  assert.equal(judged.length, 1);
  assert.doesNotMatch(judged[0], /const/);
});

test("judge failure falls back to rules and retries next time", async () => {
  const { fetchImpl, calls } = fakeJudge({ fail: true });
  const redactor = makeRedactor({ fetchImpl, retryAfterMs: 0 });
  const result = await redactor.redactText("手机 13800138000");
  assert.match(result.text, /\[\[PHONE_[0-9a-f]{8}\]\]/);

  await redactor.redactText("手机 13800138000");
  assert.equal(calls.length, 2, "failed judge results must not be cached");
});

test("allowlist keeps infrastructure values readable", async () => {
  const { fetchImpl } = fakeJudge();
  const redactor = makeRedactor({ fetchImpl, allowlist: { ips: ["10.1.2.3"], values: ["corp.internal"] } });
  const result = await redactor.redactText("server 10.1.2.3 domain corp.internal");
  assert.equal(result.text, "server 10.1.2.3 domain corp.internal");
});

test("allowlist names also suppress judge spans", async () => {
  const { fetchImpl } = fakeJudge();
  const redactor = makeRedactor({ fetchImpl, allowlist: { names: ["张三"] } });
  const result = await redactor.redactText("联系 张三");
  assert.equal(result.text, "联系 张三");
});

test("custom rules from config are applied", async () => {
  const config = deepMerge(DEFAULT_CONFIG, {
    keyFile: "",
    judge: { enabled: false },
    customRules: [{ type: "EMPLOYEE_ID", pattern: "\\bEMP-\\d{6}\\b" }],
  });
  const redactor = new Redactor({ config, key: KEY });
  const result = await redactor.redactText("工号 EMP-123456");
  assert.match(result.text, /\[\[EMPLOYEE_ID_[0-9a-f]{8}\]\]/);
});

test("restores placeholders from the in-memory reverse map", async () => {
  const { fetchImpl } = fakeJudge();
  const redactor = makeRedactor({ fetchImpl });
  const result = await redactor.redactText("手机 13800138000");
  const token = result.findings[0].token;
  assert.equal(redactor.restore(`已记录 ${token}`), "已记录 13800138000");
  assert.equal(redactor.restore("[[UNKNOWN_00000000]]"), "[[UNKNOWN_00000000]]");
});

test("restore.enabled=false keeps the one-way behavior", async () => {
  const config = deepMerge(DEFAULT_CONFIG, {
    keyFile: "",
    judge: { enabled: false },
    restore: { enabled: false },
  });
  const redactor = new Redactor({ config, key: KEY });
  const result = await redactor.redactText("手机 13800138000");
  const token = result.findings[0].token;
  assert.equal(redactor.restore(token), token);
});

test("judge cannot redact code when judgeCode is false", async () => {
  const { fetchImpl } = fakeJudge();
  const redactor = makeRedactor({ fetchImpl });
  const result = await redactor.redactText("`张三` and 张三");
  assert.match(result.text, /`张三` and \[\[PERSON_[0-9a-f]{8}\]\]/);
});
