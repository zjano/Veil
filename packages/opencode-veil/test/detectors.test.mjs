import test from "node:test";
import assert from "node:assert/strict";
import {
  COMMON_TLDS,
  compileCustomRules,
  findPii,
  idCardValid,
  looksLikeDomain,
  luhnValid,
} from "../src/detectors.mjs";

/** @param {string} text */
function found(text, options) {
  return findPii(text, options).map((span) => [span.type, span.value]);
}

test("redacts IPv4 and IPv6", () => {
  assert.deepEqual(found("服务器 10.1.2.3 与 2001:db8::1"), [
    ["IPV4", "10.1.2.3"],
    ["IPV6", "2001:db8::1"],
  ]);
  assert.deepEqual(found("listen on 0.0.0.0"), []);
  assert.deepEqual(found("loopback 127.0.0.1 ::1"), []);
});

test("redacts domains but not file names or packages", () => {
  assert.deepEqual(found("访问 https://api.corp.example.com/v1"), [["DOMAIN", "api.corp.example.com"]]);
  assert.deepEqual(found("访问 https://yyy.aaa.wang/path"), [["DOMAIN", "yyy.aaa.wang"]]);
  assert.deepEqual(found("打开 README.md、node.js、script.py、package.json"), []);
  assert.equal(looksLikeDomain("corp.internal", COMMON_TLDS), true);
  assert.equal(looksLikeDomain("script.py", COMMON_TLDS), false);
});

test("email wins over the domain inside it", () => {
  assert.deepEqual(found("邮箱 zhangsan@corp.example.com"), [["EMAIL", "zhangsan@corp.example.com"]]);
});

test("redacts URL query credentials independently", () => {
  assert.deepEqual(found("username=zhang.san&password=P@ssw0rd!"), [
    ["USERNAME", "zhang.san"],
    ["PASSWORD", "P@ssw0rd!"],
  ]);
});

test("redacts phone numbers", () => {
  assert.deepEqual(found("手机 13800138000，座机 010-12345678"), [
    ["PHONE", "13800138000"],
    ["PHONE", "010-12345678"],
  ]);
  assert.deepEqual(found("版本 v1.2.3 日期 2026-12-03"), []);
  assert.deepEqual(found("日志 2026-12-03 18:24:35,078 INFO"), []);
  assert.deepEqual(found("2026/12/03 18:24 发布"), []);
  assert.deepEqual(found("2026.12.03 18:24 发布"), []);
});

test("redacts common wallet addresses", () => {
  const valid = [
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
    "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
    "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
    "LdP8Qox1VAhCzLJNqrr74YovaWYyNBUWvL",
    "DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L",
    "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
    "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
    "addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3x",
    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
    "cosmos1m9l358xunhhwds0568za49mzhvuxx9ux8xafx2",
    "alice.near",
  ];
  for (const address of valid) {
    assert.deepEqual(found(address), [["WALLET", address]], address);
  }
  const solana = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
  assert.deepEqual(found(`sol: ${solana}`), [["WALLET", solana]]);
  assert.deepEqual(found(solana), []);
  assert.deepEqual(found("0x" + "a".repeat(64)), []);
  assert.deepEqual(found("3" + "a".repeat(39)), []);
  assert.equal(found("550e8400-e29b-41d4-a716-446655440000").some(([type]) => type === "WALLET"), false);
});

test("redacts cloud AK/SK key names and values", () => {
  const ak = "LTAI5tAbCdEfGhIjKlMn";
  const sk = "Xk9mQ2pR7sT4vW8yZ1bN6cL3dF5gH0jK";
  const secretId = "AKID" + "z8krbsJ5yKBZQpn74WFkmLPx3EXAMPLE";
  const cases = [
    [`ak = "${ak}"`, "API_KEY", ak],
    [`sk = "${sk}"`, "SECRET", sk],
    [`accessKeyId = "${ak}"`, "API_KEY", ak],
    [`accessKeySecret = "${sk}"`, "SECRET", sk],
    [`accessKey = "${sk}"`, "SECRET", sk],
    [`access_key_id = "${ak}"`, "API_KEY", ak],
    [`access_key_secret = "${sk}"`, "SECRET", sk],
    [`secretKey = "${sk}"`, "SECRET", sk],
    [`secret_key = "${sk}"`, "SECRET", sk],
    [`SecretId = "${secretId}"`, "API_KEY", secretId],
    [`SecretKey = "${sk}"`, "SECRET", sk],
    [`"sk": "${sk}"`, "SECRET", sk],
    ["AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "API_KEY", "AKIAIOSFODNN7EXAMPLE"],
    ["AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "SECRET", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"],
  ];
  for (const [text, type, value] of cases) {
    assert.deepEqual(found(text), [[type, value]], text);
  }
});

test("redacts passwords, secrets, usernames, names and addresses", () => {
  assert.deepEqual(found('password = "P@ssw0rd!"'), [["PASSWORD", "P@ssw0rd!"]]);
  assert.deepEqual(found("DB_PASSWORD=abc123"), [["PASSWORD", "abc123"]]);
  assert.deepEqual(found("DB_USER=app_user"), [["USERNAME", "app_user"]]);
  assert.deepEqual(found("api_key: sk-live-123456"), [["SECRET", "sk-live-123456"]]);
  assert.deepEqual(found("username: zhang.san"), [["USERNAME", "zhang.san"]]);
  assert.deepEqual(found("姓名：张三"), [["PERSON", "张三"]]);
  assert.deepEqual(found("地址: 北京市朝阳区建国路 1 号"), [["ADDRESS", "北京市朝阳区建国路"]]);
  assert.deepEqual(found("password: ${DB_PASSWORD}"), []);
});

test("redacts API keys, JWTs, bearer tokens and URL credentials", () => {
  assert.deepEqual(found("key sk-1234567890abcdefghij"), [["API_KEY", "sk-1234567890abcdefghij"]]);
  assert.deepEqual(found("Authorization: Bearer abcdefghijklmnopqrstuvwxyz"), [
    ["API_KEY", "abcdefghijklmnopqrstuvwxyz"],
  ]);
  assert.deepEqual(found("redis://default:s3cret@redis.internal:6379"), [
    ["CREDENTIAL", "default:s3cret"],
    ["DOMAIN", "redis.internal"],
  ]);
});

test("validates checksums", () => {
  assert.equal(luhnValid("4111111111111111"), true);
  assert.equal(luhnValid("4111111111111112"), false);
  assert.equal(idCardValid("11010519491231002X"), true);
  assert.equal(idCardValid("110105194912310021"), false);
});

test("allowlist suppresses exact values and domain suffixes", () => {
  assert.deepEqual(found("server 10.1.2.3", { allowlist: { ips: ["10.1.2.3"] } }), []);
  assert.deepEqual(found("api.corp.internal", { allowlist: { domains: ["corp.internal"] } }), []);
  assert.deepEqual(found("姓名：张三", { allowlist: { names: ["张三"] } }), []);
});

test("type switches disable one detector", () => {
  assert.deepEqual(found("服务器 10.1.2.3", { types: { IPV4: false } }), []);
});

test("custom rules match whole matches and capture groups", () => {
  const customRules = compileCustomRules([
    { type: "EMPLOYEE_ID", pattern: "\\bEMP-\\d{6}\\b" },
    { type: "PATH_USER", pattern: "/home/([^/]+)/", group: 1 },
    { type: "BROKEN", pattern: "(" },
  ]);
  assert.equal(customRules.length, 2, "invalid rules are skipped at compile time");
  assert.deepEqual(found("工号 EMP-123456", { customRules }), [["EMPLOYEE_ID", "EMP-123456"]]);
  assert.deepEqual(found("/home/zhangsan/.ssh", { customRules }), [["PATH_USER", "zhangsan"]]);
  assert.deepEqual(found("nothing", { customRules }), []);
});

test("custom rules can be disabled per type", () => {
  const customRules = compileCustomRules([{ type: "EMPLOYEE_ID", pattern: "\\bEMP-\\d{6}\\b" }]);
  assert.deepEqual(found("EMP-123456", { customRules, types: { EMPLOYEE_ID: false } }), []);
});
