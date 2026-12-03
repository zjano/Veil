/**
 * Runtime bypass switch shared by both Veil plugins.
 *
 * If `$VEIL_HOME/bypass` exists (default `~/.veil/bypass`) or `VEIL_BYPASS=1`,
 * every hook returns the original message untouched: no rules, no judge, no
 * notice. The file may contain an epoch-milliseconds expiry; an empty file
 * means "until switched off".
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { resolveVeilHome } from "./pseudonym.mjs";

/** @param {NodeJS.ProcessEnv} [env] */
export function bypassPath(env = process.env) {
  return join(resolveVeilHome(env), "bypass");
}

/** @param {NodeJS.ProcessEnv} [env] */
export function isBypassed(env = process.env) {
  const flag = env.VEIL_BYPASS?.trim().toLowerCase();
  if (flag === "1" || flag === "true" || flag === "yes" || flag === "on") return true;

  try {
    const raw = readFileSync(bypassPath(env), "utf8").trim();
    if (!raw) return true;
    const until = Number(raw);
    if (!Number.isFinite(until) || until <= 0) return true;
    return Date.now() < until;
  } catch {
    return false;
  }
}
