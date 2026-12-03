"""Keyed, one-way pseudonymization shared with the dsh plugin.

A placeholder is ``[[TYPE_<hmac>]]`` where ``<hmac>`` is the first 8 hex digits
of HMAC-SHA256(key, TYPE + NUL + normalized value). The same key file therefore
produces identical placeholders in dsh and Hermes.
"""

import hashlib
import hmac
import os
import re
import secrets

TOKEN_HEX_LENGTH = 8
KEY_FILE_NAME = "veil.key"

PLACEHOLDER_RE = re.compile(r"\[\[[A-Z][A-Z0-9_]*_[0-9a-f]+\]\]")


def resolve_veil_home(env=None):
    env = env or os.environ
    return env.get("VEIL_HOME", "").strip() or os.path.join(os.path.expanduser("~"), ".veil")


def default_key_path(home=None):
    return os.path.join(home or resolve_veil_home(), KEY_FILE_NAME)


def normalize_value(redaction_type, value):
    if redaction_type in {"EMAIL", "DOMAIN", "IPV6"}:
        return value.lower()
    if redaction_type == "IBAN":
        return re.sub(r"\s+", "", value).upper()
    if redaction_type in {"BANK_CARD", "ID_CARD"}:
        return re.sub(r"\D", "", value).upper()
    if redaction_type == "SSN":
        return re.sub(r"\D", "", value)
    if redaction_type == "PHONE":
        digits = re.sub(r"\D", "", value)
        return f"+{digits}" if value.strip().lstrip("(").startswith("+") else digits
    if redaction_type in {"PERSON", "USERNAME", "ADDRESS", "OTHER"}:
        return re.sub(r"\s+", " ", value.strip()).lower()
    return value.strip()


def load_or_create_key(path=None):
    path = path or default_key_path()
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, mode=0o700, exist_ok=True)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        fd = None
    if fd is not None:
        try:
            os.write(fd, (secrets.token_hex(32) + "\n").encode("ascii"))
        finally:
            os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read().strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
        raise ValueError("Veil key file must contain 64 hex characters")
    return bytes.fromhex(text)


class Pseudonymizer:
    def __init__(self, key=None, key_path=None, reverse=True):
        self._key = None
        self._key_path = key_path or default_key_path()
        self._reverse_enabled = reverse
        self._reverse = {}
        if key is not None:
            self._key = bytes.fromhex(key) if isinstance(key, str) else bytes(key)
            if len(self._key) < 16:
                raise ValueError("Veil key must be at least 16 bytes")

    def _get_key(self):
        if self._key is None:
            self._key = load_or_create_key(self._key_path)
        return self._key

    def token_for(self, redaction_type, value):
        digest = hmac.new(
            self._get_key(),
            f"{redaction_type}\x00{normalize_value(redaction_type, value)}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        token = f"[[{redaction_type}_{digest[:TOKEN_HEX_LENGTH]}]]"
        if self._reverse_enabled:
            self._reverse[token] = value
            if len(self._reverse) > 5000:
                self._reverse.pop(next(iter(self._reverse)))
        return token

    def restore(self, text):
        """Restore placeholders issued by this process (memory-only)."""
        if not isinstance(text, str) or not text:
            return text
        return PLACEHOLDER_RE.sub(lambda match: self._reverse.get(match.group(0), match.group(0)), text)


def placeholder_ranges(text):
    return [(match.start(), match.end()) for match in PLACEHOLDER_RE.finditer(text)]
