"""Small in-process rate limit for Sentinel's own API.

This is separate from the per-site rate limits customers configure. It only
protects this process: a multi-worker deployment should put a shared limiter
in front as well. Tests turn it off via API_RATE_LIMIT_ENABLED.
"""
import time
from collections import defaultdict
from threading import Lock

from flask import current_app, jsonify, request

_lock = Lock()
_hits = defaultdict(list)
_MAX_KEYS = 10000


def caller_key():
    """Rate-limit key: the signed-in user, or the client IP for a demo scan."""
    user = getattr(request, 'current_user', None)
    if user is not None and getattr(user, 'id', None) is not None:
        return f'user:{user.id}'
    try:
        from modules.events import get_client_ip
        ip = get_client_ip()
    except Exception:
        ip = getattr(request, 'remote_addr', None)
    return f'ip:{ip or "unknown"}'


def enforce(scope, limit, window_seconds, identity):
    """Return a 429 response when ``identity`` is over ``limit``, else None."""
    if not current_app.config.get('API_RATE_LIMIT_ENABLED', True):
        return None
    now = time.monotonic()
    key = f'{scope}:{identity}'
    with _lock:
        if len(_hits) > _MAX_KEYS:
            _hits.clear()
        recent = [stamp for stamp in _hits.get(key, []) if now - stamp < window_seconds]
        if len(recent) >= limit:
            _hits[key] = recent
            return jsonify({'error': 'Too many requests'}), 429
        recent.append(now)
        _hits[key] = recent
    return None
