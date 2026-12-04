"""Turn-scoped bypass state for the ``!!!`` message prefix.

A user message that starts with ``!!!`` puts the current turn into bypass
mode: that message and the tool results produced during the turn are sent
unredacted, while the rest of the request (including older history) is still
redacted.  The state is keyed by the identifiers Hermes already hands to
hooks (session/turn/task), so concurrent sessions do not affect each other.
"""

import threading
import time

DEFAULT_TTL_SECONDS = 2 * 60 * 60

_lock = threading.Lock()
_state = {}


def _keys(keys):
    if isinstance(keys, (str, bytes)):
        keys = (keys,)
    return [str(key) for key in keys if key]


def activate(keys, ttl=DEFAULT_TTL_SECONDS):
    now = time.time()
    with _lock:
        for key in _keys(keys):
            _state[key] = now + max(1, int(ttl))
        _prune(now)


def clear(keys):
    with _lock:
        for key in _keys(keys):
            _state.pop(key, None)


def is_active(keys):
    now = time.time()
    with _lock:
        _prune(now)
        return any(_state.get(key, 0) > now for key in _keys(keys))


def _prune(now):
    for key, expiry in list(_state.items()):
        if expiry <= now:
            del _state[key]
