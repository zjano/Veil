/**
 * Deterministic detectors for Veil.
 *
 * The rule layer is deliberately structural: every span here comes from a
 * fixed regular expression plus an optional checksum. Free-form values such as
 * names and addresses in prose are the job of the LLM judge (see redactor.mjs).
 *
 * All patterns avoid `\b` and `\w` so behavior is identical in JavaScript and
 * Python (Python's `\w` is Unicode-aware, JavaScript's is ASCII-only).
 */

/** Common public TLDs plus common private-network suffixes. */
const COMMON_TLDS = new Set(
  `com net org edu gov mil int info biz name pro mobi asia xyz online site tech store shop
  app dev cloud ai top club vip fun live life world today news blog wiki zone space website host page
  link click work art design studio agency digital media network systems solutions services group team
  company center institute academy school university email social community plus run games game travel
  city global foundation charity family home house estate properties care clinic health doctor dental
  fitness beauty salon fashion style jewelry watch camera photo photography gallery video audio music
  radio film movie tickets hotel restaurant cafe bar beer wine food recipes coffee organic farm garden
  flowers gifts toys kids baby pet dog cat wedding dating love tax legal attorney accountant finance
  financial bank insurance loans credit capital money market markets trading exchange broker realty
  realestate rentals construction builders plumbing electrician cleaning repair glass kitchen furniture
  lighting paint roofing moving storage shipping logistics transport taxi cars auto motorcycles bikes
  boats yachts flights airline airport vacations holidays cruises tours camping fishing hunting soccer
  football basketball baseball hockey tennis golf cricket rugby racing motors yoga dance band theater
  cinema museum perfume watches shoes bags clothing apparel boutique sale deals discount guide review
  reviews compare directory jobs career resume education courses training tutorial tips help support
  contact about property rent lease mortgage loan debt invest crypto bitcoin blockchain web3 gaming
  esports chat forum press podcast stream show event festival party birthday gift flower cake catering
  pub brewery winery vineyard plants trees vet horse bird fish zoo medical dentist pharmacy hospital
  therapy rehab spa massage wellness gym pilates running cycling swimming surfing ski snow resort villa
  apartment condo cabin glamping adventure safari cruise flight car parts tires garage mechanic lawyer
  land contractor locksmith hvac solar energy green eco recycle water waste oil gas mining steel metal
  wood glass plastic paper textile glasses makeup hair skin nails barber tattoo piercing book ebook
  publisher library college course tutor exam degree diploma certification coaching consulting lab
  labs works corp enterprise holdings ventures partners associates technology software cyber data
  analytics intelligence robotics automation engineering industries industrial manufacturing supply
  delivery courier freight warehouse retail wholesale marketplace auction shopping mall outlet brand
  lifestyle magazine journal times post daily weekly monthly national local town village region county
  state country continent planet earth universe galaxy star sun moon sky weather climate blue red black
  white gold silver diamond platinum luxury premium elite expert master guru ninja rockstar hero
  champion winner first prime max ultra mega super hyper turbo power force core central hub spot point
  place area room local internal lan home test wang ren xin ltd icu cyou buzz monster quest rest ink`
    .split(/\s+/)
    .filter(Boolean),
);

/** Two-letter suffixes that are far more likely to be file/code extensions. */
const DENY_2LETTER = new Set(
  `js ts jsx tsx py pyc sh bash zsh fish md mdx rs go rb pl pm cc cpp hpp hxx cs fs fsx ml mli hs
  elm ex exs erl hrl clj cljs kt kts swift dart lua jl sql asm s o a so dylib dll exe bin img iso tmp
  log env ini cfg conf yml yaml toml xml csv tsv pdf png jpg jpeg gif svg webp ico mp3 mp4 wav mov
  avi zip gz tgz tar rar 7z wasm map lock min bak old orig swp swn`
    .split(/\s+/)
    .filter(Boolean),
);

/** Multi-letter file extensions that must never be read as a domain TLD. */
const FILE_EXTENSIONS = new Set(
  `json yaml yml toml html htm css scss sass less vue svelte astro java kotlin scala groovy gradle
  python ruby perl php swift dart rust golang shell powershell dockerfile makefile cmake ninja proto
  thrift graphql sqlite parquet avro orc ipynb lockfile markdown rst text plain binary wasm`
    .split(/\s+/)
    .filter(Boolean),
);

const TYPE_VALUES = new Set(
  `str int float double bool boolean string number integer object array list dict map set tuple any
  unknown null none nil undefined void true false user users password secret token`
    .split(/\s+/)
    .filter(Boolean),
);

const PLACEHOLDER_VALUE_RE =
  /^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^{}]+\}\}|<[^>]*>|\*{2,}|x{3,}|•+)$/;

/** Priority: lower wins when two spans overlap. */
export const TYPE_PRIORITIES = Object.freeze({
  API_KEY: 0,
  PRIVATE_KEY: 0,
  JWT: 1,
  CREDENTIAL: 2,
  WALLET: 2,
  PASSWORD: 3,
  SECRET: 3,
  EMAIL: 4,
  ID_CARD: 5,
  ID_NUMBER: 5,
  BANK_CARD: 6,
  IBAN: 6,
  SSN: 7,
  IPV6: 8,
  IPV4: 9,
  PHONE: 10,
  USERNAME: 11,
  PERSON: 12,
  ADDRESS: 12,
  DOMAIN: 13,
  OTHER: 20,
});

export const DEFAULT_ALLOWLIST = Object.freeze({
  values: ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
  domains: [],
  ips: [],
  names: [],
});

const API_KEY_PATTERNS = [
  /(?<![A-Za-z0-9_-])sk-(?:ant-)?[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])LTAI[A-Za-z0-9]{12,24}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])AKID[A-Za-z0-9]{16,32}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
];

const PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

// Public wallet addresses: fixed prefixes, exact lengths, conservative alphabets.
// Bare Solana addresses are intentionally excluded (32-44 char base58 is too ambiguous).
const WALLET_PATTERNS = [
  /(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g,
  /(?<![1-9A-HJ-NP-Za-km-z])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![1-9A-HJ-NP-Za-km-z])/g,
  /(?<![a-z0-9])bc1[02-9ac-hj-np-z]{25,87}(?![a-z0-9])/g,
  /(?<![1-9A-HJ-NP-Za-km-z])T[1-9A-HJ-NP-Za-km-z]{33}(?![1-9A-HJ-NP-Za-km-z])/g,
  /(?<![1-9A-HJ-NP-Za-z])r[1-9A-HJ-NP-Za-z]{24,34}(?![1-9A-HJ-NP-Za-z])/g,
  /(?<![1-9A-HJ-NP-Za-km-z])[LM][1-9A-HJ-NP-Za-km-z]{26,33}(?![1-9A-HJ-NP-Za-km-z])/g,
  /(?<![a-z0-9])ltc1[02-9ac-hj-np-z]{25,87}(?![a-z0-9])/g,
  /(?<![1-9A-HJ-NP-Za-km-z])D[1-9A-HJ-NP-Za-km-z]{33}(?![1-9A-HJ-NP-Za-km-z])/g,
  /(?<![1-9A-HJ-NP-Za-km-z])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![1-9A-HJ-NP-Za-km-z])/g,
  /(?<![0-9A-Za-z_-])(?:EQ|UQ|Ef|Uf)[0-9A-Za-z_-]{46}(?![0-9A-Za-z_-])/g,
  /(?<![a-z0-9])addr1[02-9ac-hj-np-z]{20,100}(?![a-z0-9])/g,
  /(?<![A-Z2-7])G[A-Z2-7]{55}(?![A-Z2-7])/g,
  /(?<![a-z0-9])(?:cosmos|osmo|juno|sei|evmos|kava|akash|axelar|noble|dydx|celestia|stars|regen|stargaze|persistence|crypto)1[02-9ac-hj-np-z]{38,58}(?![a-z0-9])/g,
  /(?<![a-z0-9._-])[a-z0-9._-]{2,64}\.near(?![a-z0-9._-])/g,
];

const SOLANA_WALLET_RE =
  /\b(?:sol|solana|wallet|address)\b\s*[:=]\s*["']?([1-9A-HJ-NP-Za-km-z]{32,44})(?![1-9A-HJ-NP-Za-km-z])/gi;
const JWT_RE =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])/g;
const BEARER_RE = /(?<![A-Za-z0-9_])Bearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})/gi;
const CREDENTIAL_URL_RE =
  /(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]{1,64}):([^/\s@]{1,128})@/gi;
const EMAIL_RE =
  /(?<![A-Za-z0-9_.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}(?![A-Za-z0-9_-])/g;
const ID_CARD_RE = /(?<![0-9])\d{17}[\dXx](?![0-9])/g;
const BANK_CARD_RE = /(?<![0-9])(?:\d[ -]?){12,18}\d(?![0-9])/g;
const IBAN_RE = /(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Za-z0-9])/gi;
const SSN_RE = /(?<![0-9])\d{3}-\d{2}-\d{4}(?![0-9])/g;
const IPV4_RE =
  /(?<![0-9.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![0-9.])/g;
const IPV6_FULL_RE = /(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])/g;
const IPV6_COMPRESSED_RE =
  /(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){1,7}|:)(?::[0-9A-Fa-f]{1,4}){0,7}:?(?![0-9A-Fa-f:])/g;
const IPV4_MAPPED_RE =
  /(?<![0-9A-Fa-f:])::ffff:(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Fa-f:])/gi;
const PHONE_CN_RE = /(?<![0-9])1[3-9]\d{9}(?![0-9])/g;
const PHONE_INTL_RE = /(?<![A-Za-z0-9_.])\+?\(?\d[\d\s().-]{5,}\d(?![A-Za-z0-9_.])/g;
const DOMAIN_RE =
  /(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_-])/g;

/** key-value rules; `keys` are matched case-insensitively as whole identifiers. */
const KV_RULES = [
  {
    type: "PASSWORD",
    priority: TYPE_PRIORITIES.PASSWORD,
    keys: ["password", "passwd", "pwd", "passphrase", "密码", "口令", "密码是"],
  },
  {
    type: "SECRET",
    priority: TYPE_PRIORITIES.SECRET,
    keys: [
      "secret",
      "client_secret",
      "auth_token",
      "access_token",
      "refresh_token",
      "api_key",
      "apikey",
      "access_key",
      "access_key_id",
      "access_key_secret",
      "accesskey",
      "accesskeyid",
      "accesskeysecret",
      "secret_key",
      "secretkey",
      "secretid",
      "ak",
      "sk",
      "private_key",
      "app_secret",
      "密钥",
      "令牌",
    ],
  },
  {
    type: "USERNAME",
    priority: TYPE_PRIORITIES.USERNAME,
    keys: ["username", "user_name", "user", "login", "account", "uid", "用户名", "账号", "账户", "用户账号"],
  },
  {
    type: "PERSON",
    priority: TYPE_PRIORITIES.PERSON,
    keys: [
      "full_name",
      "first_name",
      "last_name",
      "real_name",
      "contact_name",
      "recipient",
      "姓名",
      "名字",
      "联系人",
      "收件人",
      "真实姓名",
      "负责人",
    ],
  },
  {
    type: "ADDRESS",
    priority: TYPE_PRIORITIES.ADDRESS,
    keys: [
      "address",
      "street_address",
      "street",
      "city",
      "province",
      "postal_code",
      "postcode",
      "zipcode",
      "zip",
      "地址",
      "住址",
      "收货地址",
      "省份",
      "城市",
      "邮编",
    ],
  },
];

const ENV_SECRET_RE =
  /(?<![A-Za-z0-9_])([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY|CLIENT_SECRET|USER|USERNAME|LOGIN|ACCOUNT)[A-Z0-9_]*)\s*=\s*(?:"([^"\n]{1,300})"|'([^'\n]{1,300})'|([^\s#;,\n]{1,300}))/g;

/** @param {string} raw */
export function luhnValid(raw) {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = Number(digits[i]);
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** @param {string} raw */
export function ibanValid(raw) {
  const compact = raw.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const chunk = ch >= "A" && ch <= "Z" ? String(ch.codePointAt(0) - 55) : ch;
    for (const digit of chunk) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  return remainder === 1;
}

/** @param {string} raw */
export function idCardValid(raw) {
  const value = raw.toUpperCase();
  if (!/^\d{17}[\dX]$/.test(value)) return false;
  const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
  let sum = 0;
  for (let i = 0; i < 17; i += 1) sum += Number(value[i]) * weights[i];
  return "10X98765432"[sum % 11] === value[17];
}

/** @param {string} raw */
export function validatePhone(raw) {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 7 || digits.length > 15) return false;
  const trimmed = raw.trim();
  // Dates, optionally followed by a time-of-day: the international phone regex
  // stops before the ":" of "2026-12-03 18:24", so reject that prefix as well.
  if (/^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[ T]\d{1,2}(?::\d{1,2}(?::\d{1,2})?)?)?$/.test(trimmed)) return false;
  if (/^\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}(?:[ T]\d{1,2}(?::\d{1,2}(?::\d{1,2})?)?)?$/.test(trimmed)) return false;
  if (/^v?\d+(\.\d+)+$/.test(trimmed)) return false;
  if (/^\d+(\.\d+)?%$/.test(trimmed)) return false;
  return true;
}

/** @param {string} raw */
export function validateIpv6(raw) {
  const colons = (raw.match(/:/g) ?? []).length;
  if (raw.includes("::")) return colons >= 2;
  return colons >= 7;
}

/** @param {string} value */
function domainTld(value) {
  const idx = value.lastIndexOf(".");
  return idx === -1 ? "" : value.slice(idx + 1).toLowerCase();
}

/**
 * @param {string} value
 * @param {Set<string>} tlds
 */
export function looksLikeDomain(value, tlds) {
  const labels = value.toLowerCase().split(".");
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,24}$/.test(tld)) return false;
  if (FILE_EXTENSIONS.has(tld)) return false;
  if (tld.length === 2) {
    if (DENY_2LETTER.has(tld)) return false;
    return labels.some((label) => label.length >= 2);
  }
  return tlds.has(tld);
}

/** @param {string} value */
function isPlaceholderValue(value) {
  const v = value.trim();
  if (v.length < 2 || v.length > 300) return true;
  if (TYPE_VALUES.has(v.toLowerCase())) return true;
  if (PLACEHOLDER_VALUE_RE.test(v)) return true;
  if (/[\w.$]+\s*\($/.test(v)) return true;
  return false;
}

/** @param {string} value */
function isDomainAllowlisted(value, allow) {
  const v = value.toLowerCase();
  return allow.domains.some((entry) => v === entry || v.endsWith(`.${entry}`));
}

/**
 * @param {string} type
 * @param {string} value
 * @param {{values:Set<string>,domains:string[],ips:Set<string>,names:Set<string>}} allow
 */
export function isAllowlisted(type, value, allow) {
  const v = value.trim().toLowerCase();
  if (allow.values.has(v)) return true;
  if (type === "DOMAIN" && isDomainAllowlisted(v, allow)) return true;
  if ((type === "IPV4" || type === "IPV6") && allow.ips.has(v)) return true;
  if (type === "PERSON" && allow.names.has(v)) return true;
  return false;
}

/** @param {string} value @param {string} key */
function keyValueSpan(text, match, groups) {
  const value = groups.find((g) => typeof g === "string" && g.length > 0);
  if (!value) return null;
  const rel = match[0].lastIndexOf(value);
  if (rel < 0) return null;
  const start = match.index + rel;
  return { start, end: start + value.length, value };
}

/**
 * Compile user-defined rules from config.
 *
 * Each rule: `{ type, pattern, flags?, group?, priority?, enabled? }`.
 * `group` selects a capture group (default 0 = the whole match). Invalid
 * patterns are skipped with a warning instead of breaking redaction.
 *
 * @param {Array<object>} rules
 * @param {object} [logger]
 */
export function compileCustomRules(rules = [], logger) {
  const compiled = [];
  for (const raw of Array.isArray(rules) ? rules : []) {
    if (!raw || typeof raw !== "object" || raw.enabled === false) continue;
    const pattern = typeof raw.pattern === "string" ? raw.pattern : "";
    if (!pattern) continue;
    const type =
      String(raw.type ?? raw.name ?? "CUSTOM")
        .toUpperCase()
        .replace(/[^A-Z0-9_]/g, "") || "CUSTOM";
    const parsedPriority = Number(raw.priority);
    const priority = Number.isFinite(parsedPriority)
      ? parsedPriority
      : (TYPE_PRIORITIES[type] ?? 15);
    const group = Number.isInteger(raw.group) && raw.group >= 0 ? raw.group : 0;
    const flags = new Set(["d", "g"]);
    for (const flag of String(raw.flags ?? "")) {
      if ("imsu".includes(flag)) flags.add(flag);
    }
    try {
      compiled.push({ type, priority, group, regex: new RegExp(pattern, [...flags].join("")) });
    } catch (error) {
      logger?.warn?.("[veil] invalid custom rule %s: %s", type, error?.message ?? error);
    }
  }
  return compiled;
}

/**
 * Collect every non-overlapping sensitive span in `text`.
 *
 * @param {string} text
 * @param {{allowlist?: object, types?: Record<string, boolean>, extraTlds?: string[], customRules?: Array<object>}} [options]
 * @returns {Array<{type:string,start:number,end:number,value:string,priority:number}>}
 */
export function findPii(text, options = {}) {
  if (typeof text !== "string" || text.length === 0) return [];
  const allow = normalizeAllowlist(options.allowlist);
  const enabled = options.types ?? {};
  const customRules = Array.isArray(options.customRules)
    ? options.customRules.some((rule) => rule && typeof rule.pattern === "string" && !(rule.regex instanceof RegExp))
      ? compileCustomRules(options.customRules)
      : options.customRules
    : [];
  const tlds = COMMON_TLDS;
  const extra = Array.isArray(options.extraTlds) ? options.extraTlds : [];
  for (const tld of extra) {
    if (typeof tld === "string" && /^[a-z]{2,24}$/i.test(tld)) tlds.add(tld.toLowerCase());
  }

  /** @type {Array<{type:string,priority:number,start:number,end:number,value:string}>} */
  const candidates = [];
  const add = (type, start, end, value, priorityOverride) => {
    const priority = priorityOverride ?? TYPE_PRIORITIES[type];
    if (priority === undefined) return;
    if (enabled[type] === false) return;
    if (!Number.isInteger(start) || !Number.isInteger(end) || end <= start) return;
    if (isAllowlisted(type, value, allow)) return;
    candidates.push({ type, priority, start, end, value });
  };

  const collect = (re, type, validate) => {
    for (const match of text.matchAll(re)) {
      const value = match[0];
      if (validate && !validate(value)) continue;
      const start = match.index ?? 0;
      add(type, start, start + value.length, value);
    }
  };

  for (const pattern of API_KEY_PATTERNS) collect(pattern, "API_KEY");
  collect(PRIVATE_KEY_RE, "PRIVATE_KEY");
  collect(JWT_RE, "JWT");
  for (const match of text.matchAll(BEARER_RE)) {
    const value = match[1];
    const start = (match.index ?? 0) + match[0].lastIndexOf(value);
    add("API_KEY", start, start + value.length, value);
  }
  for (const match of text.matchAll(CREDENTIAL_URL_RE)) {
    const userinfo = `${match[2]}:${match[3]}`;
    const start = (match.index ?? 0) + match[0].indexOf(userinfo);
    add("CREDENTIAL", start, start + userinfo.length, userinfo);
  }
  collect(EMAIL_RE, "EMAIL");
  collect(ID_CARD_RE, "ID_CARD", idCardValid);
  collect(BANK_CARD_RE, "BANK_CARD", luhnValid);
  collect(IBAN_RE, "IBAN", ibanValid);
  collect(SSN_RE, "SSN");
  collect(IPV6_FULL_RE, "IPV6", validateIpv6);
  collect(IPV6_COMPRESSED_RE, "IPV6", validateIpv6);
  collect(IPV4_MAPPED_RE, "IPV6");
  collect(IPV4_RE, "IPV4");
  collect(PHONE_CN_RE, "PHONE", validatePhone);
  collect(PHONE_INTL_RE, "PHONE", validatePhone);
  collect(DOMAIN_RE, "DOMAIN", (value) => looksLikeDomain(value, tlds));
  for (const pattern of WALLET_PATTERNS) collect(pattern, "WALLET");
  for (const match of text.matchAll(SOLANA_WALLET_RE)) {
    const value = match[1];
    const start = (match.index ?? 0) + match[0].indexOf(value);
    add("WALLET", start, start + value.length, value);
  }

  for (const match of text.matchAll(ENV_SECRET_RE)) {
    const key = match[1];
    const value = keyValueSpan(text, match, [match[2], match[3], match[4]]);
    if (!value || isPlaceholderValue(value.value)) continue;
    const type = /PASSWORD|PASSWD|PASS\b/i.test(key)
      ? "PASSWORD"
      : /USER|USERNAME|LOGIN|ACCOUNT/i.test(key)
        ? "USERNAME"
        : "SECRET";
    add(type, value.start, value.end, value.value);
  }

  for (const rule of customRules) {
    if (!rule || !(rule.regex instanceof RegExp)) continue;
    for (const match of text.matchAll(rule.regex)) {
      const group = rule.group ?? 0;
      const value = match[group];
      if (typeof value !== "string" || value.length === 0) continue;
      const indices = match.indices?.[group];
      const start = indices ? indices[0] : (match.index ?? 0) + match[0].indexOf(value);
      add(rule.type, start, start + value.length, value, rule.priority);
    }
  }

  for (const rule of KV_RULES) {
    // CJK keys also accept a plain space as the separator ("密码 abc"), while
    // ASCII keys require ':' or '=' so prose like "password reset" is ignored.
    for (const key of rule.keys) {
      const cjk = /[\u4e00-\u9fff]/.test(key);
      const separator = cjk ? "(?:[:=：]|\\s*为\\s*|\\s*是\\s*|\\s+)" : "(?:[:=：])";
      const re = new RegExp(
        `(?<![A-Za-z0-9_])["']?${escapeRegExp(key)}["']?\\s*${separator}\\s*` +
          `(?:"([^"\\n]{1,300})"|'([^'\\n]{1,300})'|([^\\s,;，；&?)\\]}\\n]{1,300}))`,
        "gi",
      );
      for (const match of text.matchAll(re)) {
        const value = keyValueSpan(text, match, [match[1], match[2], match[3]]);
        if (!value || isPlaceholderValue(value.value)) continue;
        add(rule.type, value.start, value.end, value.value);
      }
    }
  }

  candidates.sort(
    (a, b) => a.priority - b.priority || b.end - b.start - (a.end - a.start) || a.start - b.start,
  );
  const accepted = [];
  for (const candidate of candidates) {
    if (!accepted.some((span) => candidate.start < span.end && span.start < candidate.end)) {
      accepted.push(candidate);
    }
  }
  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}

/** @param {unknown} allowlist */
export function normalizeAllowlist(allowlist) {
  const source = allowlist && typeof allowlist === "object" ? allowlist : {};
  const list = (key) => (Array.isArray(source[key]) ? source[key] : []);
  const defaults = DEFAULT_ALLOWLIST;
  const configuredValues = list("values");
  return {
    values: new Set(
      (configuredValues.length > 0 ? configuredValues : defaults.values)
        .filter((v) => typeof v === "string" && v.length > 0)
        .map((v) => v.toLowerCase()),
    ),
    domains: [...list("domains")]
      .filter((v) => typeof v === "string" && v.length > 0)
      .map((v) => v.toLowerCase().replace(/^\.+/, "")),
    ips: new Set(
      [...list("ips")]
        .filter((v) => typeof v === "string" && v.length > 0)
        .map((v) => v.toLowerCase()),
    ),
    names: new Set(
      [...list("names")]
        .filter((v) => typeof v === "string" && v.length > 0)
        .map((v) => v.toLowerCase()),
    ),
  };
}

/** @param {string} value */
export function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export { COMMON_TLDS, FILE_EXTENSIONS, domainTld };
