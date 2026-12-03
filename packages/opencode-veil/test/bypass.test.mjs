import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bypassPath, isBypassed } from "../src/bypass.mjs";

test("bypass switch follows the file and the env flag", () => {
  const home = mkdtempSync(join(tmpdir(), "veil-bypass-"));
  const env = { VEIL_HOME: home };
  try {
    assert.equal(isBypassed(env), false, "no file means redaction is on");

    writeFileSync(bypassPath(env), "");
    assert.equal(isBypassed(env), true, "an empty file means bypass indefinitely");

    writeFileSync(bypassPath(env), String(Date.now() - 1000));
    assert.equal(isBypassed(env), false, "an expired timestamp restores redaction");

    writeFileSync(bypassPath(env), String(Date.now() + 60_000));
    assert.equal(isBypassed(env), true, "a future timestamp keeps bypass active");

    assert.equal(isBypassed({ ...env, VEIL_BYPASS: "1" }), true, "env flag forces bypass");
    assert.equal(isBypassed({ ...env, VEIL_BYPASS: "0" }), true, "file still wins when env is off");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
