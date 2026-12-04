"""Deterministic detectors for Veil (Python port of the dsh rule layer)."""

import re

TYPE_PRIORITIES = {
    "API_KEY": 0,
    "PRIVATE_KEY": 0,
    "JWT": 1,
    "CREDENTIAL": 2,
    "WALLET": 2,
    "PASSWORD": 3,
    "SECRET": 3,
    "EMAIL": 4,
    "ID_CARD": 5,
    "ID_NUMBER": 5,
    "BANK_CARD": 6,
    "IBAN": 6,
    "SSN": 7,
    "IPV6": 8,
    "IPV4": 9,
    "PHONE": 10,
    "USERNAME": 11,
    "PERSON": 12,
    "ADDRESS": 12,
    "DOMAIN": 13,
    "OTHER": 20,
}

DEFAULT_ALLOWLIST = {
    "values": ["localhost", "127.0.0.1", "::1", "0.0.0.0"],
    "domains": [],
    "ips": [],
    "names": [],
}

COMMON_TLDS = set(
    """com net org edu gov mil int info biz name pro mobi asia xyz online site tech store shop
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
    place area room local internal lan home test wang ren xin ltd icu cyou buzz monster quest rest ink""".split()
)

DENY_2LETTER = set(
    """js ts jsx tsx py pyc sh bash zsh fish md mdx rs go rb pl pm cc cpp hpp hxx cs fs fsx ml mli hs
    elm ex exs erl hrl clj cljs kt kts swift dart lua jl sql asm s o a so dylib dll exe bin img iso tmp
    log env ini cfg conf yml yaml toml xml csv tsv pdf png jpg jpeg gif svg webp ico mp3 mp4 wav mov
    avi zip gz tgz tar rar 7z wasm map lock min bak old orig swp swn""".split()
)

FILE_EXTENSIONS = set(
    """json yaml yml toml html htm css scss sass less vue svelte astro java kotlin scala groovy gradle
    python ruby perl php swift dart rust golang shell powershell dockerfile makefile cmake ninja proto
    thrift graphql sqlite parquet avro orc ipynb lockfile markdown rst text plain binary wasm""".split()
)

TYPE_VALUES = set(
    """str int float double bool boolean string number integer object array list dict map set tuple any
    unknown null none nil undefined void true false user users password secret token""".split()
)

PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^{}]+\}\}|<[^>]*>|\*{2,}|x{3,}|•+)$"
)

API_KEY_PATTERNS = [
    re.compile(r"(?<![A-Za-z0-9_-])sk-(?:ant-)?[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])LTAI[A-Za-z0-9]{12,24}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])AKID[A-Za-z0-9]{16,32}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
]

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
)
BEARER_RE = re.compile(r"(?<![A-Za-z0-9_])Bearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})", re.IGNORECASE)
CREDENTIAL_URL_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]*://)([^/\s:@]{1,64}):([^/\s@]{1,128})@", re.IGNORECASE
)
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}(?![A-Za-z0-9_-])"
)
ID_CARD_RE = re.compile(r"(?<![0-9])\d{17}[\dXx](?![0-9])")
BANK_CARD_RE = re.compile(r"(?<![0-9])(?:\d[ -]?){12,18}\d(?![0-9])")
IBAN_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Za-z0-9])",
    re.IGNORECASE,
)
SSN_RE = re.compile(r"(?<![0-9])\d{3}-\d{2}-\d{4}(?![0-9])")
IPV4_RE = re.compile(
    r"(?<![0-9.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![0-9.])"
)
IPV6_FULL_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])"
)
IPV6_COMPRESSED_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){1,7}|:)(?::[0-9A-Fa-f]{1,4}){0,7}:?(?![0-9A-Fa-f:])"
)
IPV4_MAPPED_RE = re.compile(
    r"(?<![0-9A-Fa-f:])::ffff:(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Fa-f:])", re.IGNORECASE
)
PHONE_CN_RE = re.compile(r"(?<![0-9])1[3-9]\d{9}(?![0-9])")
PHONE_INTL_RE = re.compile(r"(?<![A-Za-z0-9_.])\+?\(?\d[\d\s().-]{5,}\d(?![A-Za-z0-9_.])")
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_-])"
)

# Public wallet addresses. These are intentionally conservative: fixed prefixes,
# exact lengths, base58/base32 alphabets, and no bare Solana addresses (a 32-44
# char base58 string is indistinguishable from an arbitrary ID without a label).
WALLET_PATTERNS = [
    ("EVM", re.compile(r"(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")),
    ("BTC", re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![1-9A-HJ-NP-Za-km-z])")),
    ("BTC", re.compile(r"(?<![a-z0-9])bc1[02-9ac-hj-np-z]{25,87}(?![a-z0-9])")),
    ("TRON", re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])T[1-9A-HJ-NP-Za-km-z]{33}(?![1-9A-HJ-NP-Za-km-z])")),
    ("XRP", re.compile(r"(?<![1-9A-HJ-NP-Za-z])r[1-9A-HJ-NP-Za-z]{24,34}(?![1-9A-HJ-NP-Za-z])")),
    ("LTC", re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[LM][1-9A-HJ-NP-Za-km-z]{26,33}(?![1-9A-HJ-NP-Za-km-z])")),
    ("LTC", re.compile(r"(?<![a-z0-9])ltc1[02-9ac-hj-np-z]{25,87}(?![a-z0-9])")),
    ("DOGE", re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])D[1-9A-HJ-NP-Za-km-z]{33}(?![1-9A-HJ-NP-Za-km-z])")),
    ("XMR", re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![1-9A-HJ-NP-Za-km-z])")),
    ("TON", re.compile(r"(?<![0-9A-Za-z_-])(?:EQ|UQ|Ef|Uf)[0-9A-Za-z_-]{46}(?![0-9A-Za-z_-])")),
    ("ADA", re.compile(r"(?<![a-z0-9])addr1[02-9ac-hj-np-z]{20,100}(?![a-z0-9])")),
    ("XLM", re.compile(r"(?<![A-Z2-7])G[A-Z2-7]{55}(?![A-Z2-7])")),
    (
        "ATOM",
        re.compile(
            r"(?<![a-z0-9])(?:cosmos|osmo|juno|sei|evmos|kava|akash|axelar|noble|dydx|celestia|stars|regen|stargaze|persistence|crypto)1[02-9ac-hj-np-z]{38,58}(?![a-z0-9])"
        ),
    ),
    ("NEAR", re.compile(r"(?<![a-z0-9._-])[a-z0-9._-]{2,64}\.near(?![a-z0-9._-])")),
]

# Solana addresses are only matched when a label makes the intent explicit.
SOLANA_WALLET_RE = re.compile(
    r"(?i)\b(?:sol|solana|wallet|address)\b\s*[:=]\s*[\"']?([1-9A-HJ-NP-Za-km-z]{32,44})(?![1-9A-HJ-NP-Za-km-z])"
)

KV_RULES = [
    {
        "type": "PASSWORD",
        "keys": ["password", "passwd", "pwd", "passphrase", "密码", "口令", "密码是"],
    },
    {
        "type": "SECRET",
        "keys": [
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
        "type": "USERNAME",
        "keys": ["username", "user_name", "user", "login", "account", "uid", "用户名", "账号", "账户", "用户账号"],
    },
    {
        "type": "PERSON",
        "keys": [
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
        "type": "ADDRESS",
        "keys": [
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
]

ENV_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY|CLIENT_SECRET|USER|USERNAME|LOGIN|ACCOUNT)[A-Z0-9_]*)\s*=\s*(?:\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|([^\s#;,\n]{1,300}))"
)


def luhn_valid(raw):
    digits = re.sub(r"\D", "", raw)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    double = False
    for char in reversed(digits):
        value = int(char)
        if double:
            value *= 2
            if value > 9:
                value -= 9
        total += value
        double = not double
    return total % 10 == 0


def iban_valid(raw):
    compact = re.sub(r"\s+", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for char in rearranged:
        chunk = str(ord(char) - 55) if "A" <= char <= "Z" else char
        for digit in chunk:
            remainder = (remainder * 10 + int(digit)) % 97
    return remainder == 1


def id_card_valid(raw):
    value = raw.upper()
    if not re.fullmatch(r"\d{17}[\dX]", value):
        return False
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    total = sum(int(value[i]) * weights[i] for i in range(17))
    return "10X98765432"[total % 11] == value[17]


def validate_phone(raw):
    digits = re.sub(r"\D", "", raw)
    if not 7 <= len(digits) <= 15:
        return False
    trimmed = raw.strip()
    # Dates, optionally followed by a time-of-day: the international phone regex
    # stops before the ":" of "2026-12-03 18:24", so reject that prefix as well.
    if re.fullmatch(r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[ T]\d{1,2}(?::\d{1,2}(?::\d{1,2})?)?)?", trimmed):
        return False
    if re.fullmatch(r"\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}(?:[ T]\d{1,2}(?::\d{1,2}(?::\d{1,2})?)?)?", trimmed):
        return False
    if re.fullmatch(r"v?\d+(\.\d+)+", trimmed):
        return False
    if re.fullmatch(r"\d+(\.\d+)?%", trimmed):
        return False
    return True


def validate_ipv6(raw):
    colons = raw.count(":")
    if "::" in raw:
        return colons >= 2
    return colons >= 7


def looks_like_domain(value, tlds):
    labels = value.lower().split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if not re.fullmatch(r"[a-z]{2,24}", tld):
        return False
    if tld in FILE_EXTENSIONS:
        return False
    if len(tld) == 2:
        if tld in DENY_2LETTER:
            return False
        return any(len(label) >= 2 for label in labels)
    return tld in tlds


def _is_placeholder_value(value):
    text = value.strip()
    if len(text) < 2 or len(text) > 300:
        return True
    if text.lower() in TYPE_VALUES:
        return True
    if PLACEHOLDER_VALUE_RE.fullmatch(text):
        return True
    if re.fullmatch(r"[\w.$]+\s*\(", text):
        return True
    return False


def normalize_allowlist(allowlist):
    source = allowlist if isinstance(allowlist, dict) else {}

    def items(key):
        value = source.get(key)
        return [item for item in value if isinstance(item, str) and item] if isinstance(value, list) else []

    configured_values = items("values")
    return {
        "values": {
            item.lower() for item in (configured_values if configured_values else DEFAULT_ALLOWLIST["values"])
        },
        "domains": [item.lower().lstrip(".") for item in items("domains")],
        "ips": {item.lower() for item in items("ips")},
        "names": {item.lower() for item in items("names")},
    }


def is_allowlisted(redaction_type, value, allow):
    text = value.strip().lower()
    if text in allow["values"]:
        return True
    if redaction_type == "DOMAIN":
        if any(text == domain or text.endswith("." + domain) for domain in allow["domains"]):
            return True
    if redaction_type in {"IPV4", "IPV6"} and text in allow["ips"]:
        return True
    if redaction_type == "PERSON" and text in allow["names"]:
        return True
    return False


def _key_value_span(match, groups):
    value = next((group for group in groups if group), None)
    if not value:
        return None
    relative = match.group(0).rfind(value)
    if relative < 0:
        return None
    start = match.start() + relative
    return start, start + len(value), value


def compile_custom_rules(rules, logger=None):
    """Compile user rules: {type, pattern, flags?, group?, priority?, enabled?}."""
    compiled = []
    for raw in rules if isinstance(rules, list) else []:
        if not isinstance(raw, dict) or raw.get("enabled") is False:
            continue
        pattern = raw.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            continue
        redaction_type = re.sub(
            r"[^A-Z0-9_]", "", str(raw.get("type") or raw.get("name") or "CUSTOM").upper()
        ) or "CUSTOM"
        try:
            priority = int(raw["priority"]) if raw.get("priority") is not None else None
        except (TypeError, ValueError):
            priority = None
        if priority is None:
            priority = TYPE_PRIORITIES.get(redaction_type, 15)
        group = raw.get("group") if isinstance(raw.get("group"), int) and raw.get("group") >= 0 else 0
        flags = 0
        for flag in str(raw.get("flags") or ""):
            flags |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}.get(flag, 0)
        try:
            compiled.append(
                {
                    "type": redaction_type,
                    "priority": priority,
                    "group": group,
                    "regex": re.compile(pattern, flags),
                }
            )
        except re.error as error:
            if logger is not None:
                logger.warning("veil: invalid custom rule %s: %s", redaction_type, error)
    return compiled


def find_pii(text, options=None):
    """Return non-overlapping sensitive spans: {type,start,end,value,priority}."""
    if not isinstance(text, str) or not text:
        return []
    options = options or {}
    allow = normalize_allowlist(options.get("allowlist"))
    enabled = options.get("types") or {}
    custom_rules = options.get("customRules") or []
    if any(isinstance(rule, dict) and "pattern" in rule for rule in custom_rules):
        custom_rules = compile_custom_rules(custom_rules)
    tlds = set(COMMON_TLDS)
    for tld in options.get("extraTlds") or []:
        if isinstance(tld, str) and re.fullmatch(r"[a-z]{2,24}", tld, re.IGNORECASE):
            tlds.add(tld.lower())

    candidates = []

    def add(redaction_type, start, end, value, priority=None):
        if priority is None:
            priority = TYPE_PRIORITIES.get(redaction_type)
        if priority is None:
            return
        if enabled.get(redaction_type) is False:
            return
        if not isinstance(start, int) or not isinstance(end, int) or end <= start:
            return
        if is_allowlisted(redaction_type, value, allow):
            return
        candidates.append(
            {
                "type": redaction_type,
                "priority": priority,
                "start": start,
                "end": end,
                "value": value,
            }
        )

    def collect(pattern, redaction_type, validate=None):
        for match in pattern.finditer(text):
            value = match.group(0)
            if validate and not validate(value):
                continue
            add(redaction_type, match.start(), match.end(), value)

    for pattern in API_KEY_PATTERNS:
        collect(pattern, "API_KEY")
    collect(PRIVATE_KEY_RE, "PRIVATE_KEY")
    collect(JWT_RE, "JWT")
    for match in BEARER_RE.finditer(text):
        value = match.group(1)
        start = match.start() + match.group(0).rfind(value)
        add("API_KEY", start, start + len(value), value)
    for match in CREDENTIAL_URL_RE.finditer(text):
        userinfo = f"{match.group(2)}:{match.group(3)}"
        start = match.start() + match.group(0).find(userinfo)
        add("CREDENTIAL", start, start + len(userinfo), userinfo)
    collect(EMAIL_RE, "EMAIL")
    collect(ID_CARD_RE, "ID_CARD", id_card_valid)
    collect(BANK_CARD_RE, "BANK_CARD", luhn_valid)
    collect(IBAN_RE, "IBAN", iban_valid)
    collect(SSN_RE, "SSN")
    collect(IPV6_FULL_RE, "IPV6", validate_ipv6)
    collect(IPV6_COMPRESSED_RE, "IPV6", validate_ipv6)
    collect(IPV4_MAPPED_RE, "IPV6")
    collect(IPV4_RE, "IPV4")
    collect(PHONE_CN_RE, "PHONE", validate_phone)
    collect(PHONE_INTL_RE, "PHONE", validate_phone)
    collect(DOMAIN_RE, "DOMAIN", lambda value: looks_like_domain(value, tlds))
    for _kind, pattern in WALLET_PATTERNS:
        collect(pattern, "WALLET")
    for match in SOLANA_WALLET_RE.finditer(text):
        value = match.group(1)
        add("WALLET", match.start(1), match.start(1) + len(value), value)

    for match in ENV_SECRET_RE.finditer(text):
        key = match.group(1)
        span = _key_value_span(match, [match.group(2), match.group(3), match.group(4)])
        if not span or _is_placeholder_value(span[2]):
            continue
        if re.search(r"PASSWORD|PASSWD|PASS\b", key, re.IGNORECASE):
            redaction_type = "PASSWORD"
        elif re.search(r"USER|USERNAME|LOGIN|ACCOUNT", key, re.IGNORECASE):
            redaction_type = "USERNAME"
        else:
            redaction_type = "SECRET"
        add(redaction_type, span[0], span[1], span[2])

    for rule in custom_rules:
        regex = rule.get("regex") if isinstance(rule, dict) else None
        if regex is None:
            continue
        group = rule.get("group", 0)
        for match in regex.finditer(text):
            value = match.group(group) if group <= (match.re.groups or 0) else None
            if not isinstance(value, str) or not value:
                continue
            add(rule["type"], match.start(group), match.end(group), value, rule.get("priority"))

    for rule in KV_RULES:
        for key in rule["keys"]:
            cjk = bool(re.search(r"[\u4e00-\u9fff]", key))
            separator = r"(?:[:=：]|\s*为\s*|\s*是\s*|\s+)" if cjk else r"(?:[:=：])"
            pattern = re.compile(
                r"(?<![A-Za-z0-9_])[\"']?"
                + re.escape(key)
                + r"[\"']?\s*"
                + separator
                + r"\s*(?:\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|([^\s,;，；&?)\]}]{1,300}))",
                re.IGNORECASE,
            )
            for match in pattern.finditer(text):
                span = _key_value_span(match, [match.group(1), match.group(2), match.group(3)])
                if not span or _is_placeholder_value(span[2]):
                    continue
                add(rule["type"], span[0], span[1], span[2])

    candidates.sort(key=lambda span: (span["priority"], -(span["end"] - span["start"]), span["start"]))
    accepted = []
    for candidate in candidates:
        if not any(
            candidate["start"] < span["end"] and span["start"] < candidate["end"] for span in accepted
        ):
            accepted.append(candidate)
    accepted.sort(key=lambda span: span["start"])
    return accepted
