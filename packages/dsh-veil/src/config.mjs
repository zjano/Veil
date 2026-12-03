/**
 * Configuration loading shared by both Veil plugins.
 *
 * Precedence (lowest → highest):
 *   1. built-in defaults
 *   2. inline plugin config (dsh `cordis.patch.yml` / Cordis config)
 *   3. `~/.veil/config.json` (or `$VEIL_CONFIG`)
 *   4. `VEIL_*` environment variables
 *
 * The shared file is intentionally above the inline config so one file can
 * govern both dsh and Hermes installations.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { defaultKeyPath, resolveVeilHome } from "./pseudonym.mjs";

export const DEFAULT_CONFIG = Object.freeze({
  enabled: true,
  notify: true,
  debug: false,
  systemPrompt: true,
  toolResults: true,
  keyFile: "",
  extraTlds: [],
  types: {},
  customRules: [],
  restore: {
    enabled: true,
  },
  allowlist: {
    values: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
    domains: [],
    ips: [],
    names: [],
  },
  judge: {
    enabled: true,
    baseUrl: "http://127.0.0.1:11434/v1",
    apiKey: "",
    model: "",
    timeoutMs: 4000,
    retryAfterMs: 60000,
    maxCharsPerText: 8000,
    maxTextsPerCall: 12,
    maxCallsPerStep: 3,
    judgeCode: false,
    temperature: 0,
  },
});

/** @param {unknown} value */
function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Deep merge that ignores `undefined`; arrays are replaced, not concatenated. */
export function deepMerge(base, override) {
  if (!isPlainObject(override)) return base;
  const out = { ...base };
  for (const [key, value] of Object.entries(override)) {
    if (value === undefined) continue;
    out[key] = isPlainObject(value) && isPlainObject(base?.[key]) ? deepMerge(base[key], value) : value;
  }
  return out;
}

/** @param {NodeJS.ProcessEnv} [env] */
export function defaultConfigPath(env = process.env) {
  return env.VEIL_CONFIG?.trim() || join(resolveVeilHome(env), "config.json");
}

/** @param {NodeJS.ProcessEnv} [env] */
function envOverrides(env) {
  const out = {};
  const bool = (name) => {
    const raw = env[name]?.trim().toLowerCase();
    if (raw === "1" || raw === "true" || raw === "yes" || raw === "on") return true;
    if (raw === "0" || raw === "false" || raw === "no" || raw === "off") return false;
    return undefined;
  };
  const str = (name) => {
    const raw = env[name]?.trim();
    return raw ? raw : undefined;
  };
  const num = (name) => {
    const raw = Number(env[name]);
    return Number.isFinite(raw) && raw > 0 ? raw : undefined;
  };

  const enabled = bool("VEIL_ENABLED");
  if (enabled !== undefined) out.enabled = enabled;
  const notify = bool("VEIL_NOTIFY");
  if (notify !== undefined) out.notify = notify;
  const debug = bool("VEIL_DEBUG");
  if (debug !== undefined) out.debug = debug;

  const judge = {};
  const judgeEnabled = bool("VEIL_JUDGE_ENABLED");
  if (judgeEnabled !== undefined) judge.enabled = judgeEnabled;
  const baseUrl = str("VEIL_JUDGE_BASE_URL");
  if (baseUrl) judge.baseUrl = baseUrl;
  const apiKey = str("VEIL_JUDGE_API_KEY");
  if (apiKey) judge.apiKey = apiKey;
  const model = str("VEIL_JUDGE_MODEL");
  if (model) judge.model = model;
  const timeout = num("VEIL_JUDGE_TIMEOUT_MS");
  if (timeout) judge.timeoutMs = timeout;
  const judgeCode = bool("VEIL_JUDGE_CODE");
  if (judgeCode !== undefined) judge.judgeCode = judgeCode;
  if (Object.keys(judge).length > 0) out.judge = judge;

  const allow = str("VEIL_ALLOWLIST");
  if (allow) {
    out.allowlist = {
      values: allow
        .split(",")
        .map((v) => v.trim())
        .filter(Boolean),
    };
  }
  return out;
}

/**
 * @param {{configFile?: string, overrides?: object, env?: NodeJS.ProcessEnv}} [options]
 */
export function loadConfig(options = {}) {
  const env = options.env ?? process.env;
  const path = options.configFile?.trim() || defaultConfigPath(env);

  let config = deepMerge(DEFAULT_CONFIG, options.overrides ?? {});

  if (existsSync(path)) {
    try {
      const fileConfig = JSON.parse(readFileSync(path, "utf8"));
      config = deepMerge(config, fileConfig);
    } catch (error) {
      // A broken shared config must not take the agent down; fall back to
      // defaults and let the caller log a warning.
      config.__loadError = error instanceof Error ? error.message : String(error);
    }
  }

  config = deepMerge(config, envOverrides(env));
  if (!config.keyFile || typeof config.keyFile !== "string") {
    config.keyFile = defaultKeyPath(resolveVeilHome(env));
  }
  config.__configPath = path;
  return config;
}
