/**
 * Keyed, one-way pseudonymization.
 *
 * A placeholder is `[[TYPE_<hmac>]]`, where `<hmac>` is the first 8 hex digits
 * of HMAC-SHA256(key, TYPE + NUL + normalized value). The same value therefore
 * maps to the same placeholder in every session, in every process, and after a
 * restart — including across the dsh and Hermes plugins when they share a key
 * file. No value → token table is kept anywhere.
 */

import { createHmac, randomBytes } from "node:crypto";
import { chmodSync, closeSync, mkdirSync, openSync, readFileSync, statSync, writeSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const TOKEN_HEX_LENGTH = 8;
export const KEY_FILE_NAME = "veil.key";

const PLACEHOLDER_RE = /\[\[[A-Z][A-Z0-9_]*_[0-9a-f]+\]\]/g;

/** @param {string} type @param {string} hash */
export function makeToken(type, hash) {
  return `[[${type}_${hash}]]`;
}

/** @param {string} type @param {string} value */
export function normalizeValue(type, value) {
  switch (type) {
    case "EMAIL":
    case "DOMAIN":
    case "IPV6":
      return value.toLowerCase();
    case "IBAN":
      return value.replace(/\s+/g, "").toUpperCase();
    case "BANK_CARD":
    case "ID_CARD":
      return value.replace(/\D/g, "").toUpperCase();
    case "SSN":
      return value.replace(/\D/g, "");
    case "PHONE": {
      const digits = value.replace(/\D/g, "");
      return value.trim().replace(/^\(/, "").startsWith("+") ? `+${digits}` : digits;
    }
    case "PERSON":
    case "USERNAME":
    case "ADDRESS":
    case "OTHER":
      return value.trim().replace(/\s+/g, " ").toLowerCase();
    default:
      return value.trim();
  }
}

/** @param {string} [home] */
export function defaultKeyPath(home = resolveVeilHome()) {
  return join(home, KEY_FILE_NAME);
}

/** @param {NodeJS.ProcessEnv} [env] */
export function resolveVeilHome(env = process.env) {
  return env.VEIL_HOME?.trim() || join(homedir(), ".veil");
}

/** @param {Buffer} raw */
function parseKey(raw) {
  const text = raw.toString("utf8").trim();
  if (!/^[0-9a-f]{64}$/i.test(text)) {
    throw new Error("Veil key file must contain 64 hex characters");
  }
  return Buffer.from(text, "hex");
}

/**
 * Read the per-install key, creating it (32 random bytes, hex, mode 0600) on
 * first use. Creation is exclusive so two processes racing agree on one key.
 *
 * @param {string} [path]
 * @returns {Buffer}
 */
export function loadOrCreateKey(path = defaultKeyPath()) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  let fd;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch (error) {
    if (error?.code !== "EEXIST") throw error;
  }
  if (fd !== undefined) {
    try {
      writeSync(fd, `${randomBytes(32).toString("hex")}\n`);
    } finally {
      closeSync(fd);
    }
  }
  try {
    if ((statSync(path).mode & 0o077) !== 0) chmodSync(path, 0o600);
  } catch {
    // Windows ignores POSIX modes; the file is still user-scoped.
  }
  return parseKey(readFileSync(path));
}

/** Ranges of existing placeholders, which must never be re-detected. */
export function placeholderRanges(text) {
  const ranges = [];
  PLACEHOLDER_RE.lastIndex = 0;
  let match;
  while ((match = PLACEHOLDER_RE.exec(text)) !== null) {
    ranges.push([match.index, match.index + match[0].length]);
  }
  return ranges;
}

export class Pseudonymizer {
  #key;
  #keySource;
  #issued = new Set();
  #reverse = new Map();
  #reverseEnabled;

  /**
   * @param {{key?: Buffer|string, keyPath?: string, keySource?: () => Buffer, reverse?: boolean}} [options]
   */
  constructor(options = {}) {
    this.#reverseEnabled = options.reverse !== false;
    if (typeof options.keySource === "function") {
      this.#keySource = options.keySource;
    } else if (options.key !== undefined) {
      const key = Buffer.isBuffer(options.key) ? options.key : Buffer.from(options.key, "hex");
      if (key.length < 16) throw new Error("Veil key must be at least 16 bytes");
      this.#keySource = () => key;
    } else {
      const keyPath = options.keyPath ?? defaultKeyPath();
      this.#keySource = () => loadOrCreateKey(keyPath);
    }
  }

  /** @param {string} type @param {string} value */
  tokenFor(type, value) {
    this.#key ??= this.#keySource();
    const hash = createHmac("sha256", this.#key)
      .update(`${type}\u0000${normalizeValue(type, value)}`)
      .digest("hex")
      .slice(0, TOKEN_HEX_LENGTH);
    const token = makeToken(type, hash);
    if (this.#reverseEnabled) {
      this.#reverse.set(token, value);
      if (this.#reverse.size > 5000) {
        this.#reverse.delete(this.#reverse.keys().next().value);
      }
    }
    return token;
  }

  /**
   * Restore placeholders issued by this process (in-memory only; never written
   * to disk). Unknown tokens are left untouched.
   *
   * @param {string} text
   */
  restore(text) {
    if (typeof text !== "string" || text.length === 0) return text;
    return text.replace(/\[\[[A-Z][A-Z0-9_]*_[0-9a-f]+\]\]/g, (token) => this.#reverse.get(token) ?? token);
  }

  /** @returns {number} distinct placeholders issued by this instance */
  get size() {
    return this.#issued.size;
  }

  /** @param {string} token */
  markIssued(token) {
    this.#issued.add(token);
  }
}
