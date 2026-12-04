import test from "node:test";
import assert from "node:assert/strict";
import {
  activateTurnBypass,
  clearTurnBypass,
  isTurnBypassed,
  stripTurnMarker,
} from "../src/turn.mjs";

test("turn marker strips from the latest user text message", () => {
  const messages = [
    { role: "user", content: "old" },
    { role: "assistant", content: "ok" },
    { role: "user", content: "!!! inspect this" },
  ];
  const scan = stripTurnMarker(messages);
  assert.equal(scan.original, "!!! inspect this");
  assert.equal(scan.stripped, "inspect this");
  assert.equal(scan.messages[2].content, "inspect this");
  assert.equal(messages[2].content, "!!! inspect this");
});

test("turn marker works inside a text block", () => {
  const messages = [{ role: "user", content: [{ type: "text", text: "!!! hello" }] }];
  const scan = stripTurnMarker(messages);
  assert.equal(scan.original, "!!! hello");
  assert.equal(scan.stripped, "hello");
  assert.equal(scan.messages[0].content[0].text, "hello");
});

test("tool-result-only user messages cannot enable the marker", () => {
  const messages = [{ role: "user", content: [{ type: "tool_result", content: "!!! output" }] }];
  const scan = stripTurnMarker(messages);
  assert.equal(scan.original, null);
  assert.equal(scan.sawUserText, false);
});

test("a new user message clears the marker", () => {
  const messages = [
    { role: "user", content: "!!! old" },
    { role: "assistant", content: "done" },
    { role: "user", content: "new question" },
  ];
  const scan = stripTurnMarker(messages);
  assert.equal(scan.original, null);
  assert.equal(scan.sawUserText, true);
});

test("bypass state is turn scoped and clearable", () => {
  clearTurnBypass();
  assert.equal(isTurnBypassed(), false);
  activateTurnBypass(50);
  assert.equal(isTurnBypassed(), true);
  clearTurnBypass();
  assert.equal(isTurnBypassed(), false);
});
