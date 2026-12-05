"""Seal notification config at rest with Fernet.

New rows use ``enc:v2:`` (Fernet). Legacy ``enc:v1:`` (HMAC-CTR) and
plaintext JSON keep decrypting so existing WhatsApp/Telegram channels
continue to work. Writes always produce v2.
"""
import base64
import hashlib
import hmac
import json

from cryptography.fernet import Fernet, InvalidToken

_PREFIX_V1 = 'enc:v1:'
_PREFIX_V2 = 'enc:v2:'


def seal_secret(app_config=None) -> str:
    """Dedicated seal key, falling back to Flask SECRET_KEY.

    SENTINEL_SEAL_KEY is preferred so notification secrets are not tied only
    to the cookie/JWT material. Existing deployments without it keep using
    SECRET_KEY, which is what enc:v1 rows were sealed with.
    """
    if app_config is None:
        try:
            from flask import current_app, has_app_context
            if has_app_context():
                app_config = current_app.config
        except Exception:
            app_config = None
    if not app_config:
        return ''
    return (app_config.get('SENTINEL_SEAL_KEY') or app_config.get('SECRET_KEY') or '')


def _fernet(secret: str) -> Fernet:
    digest = hashlib.sha256((secret or '').encode('utf-8')).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _v1_key(material: str) -> bytes:
    return hashlib.sha256((material or '').encode('utf-8')).digest()


def _v1_stream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(key, nonce + counter.to_bytes(4, 'big'), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def _open_v1(secret: str, stored: str):
    try:
        blob = base64.urlsafe_b64decode(stored[len(_PREFIX_V1):].encode('ascii'))
        nonce, mac, ciphertext = blob[:16], blob[16:48], blob[48:]
        key = _v1_key(secret)
        expected = hmac.new(key, b'seal' + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            return None
        stream = _v1_stream(key, nonce, len(ciphertext))
        raw = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return raw.decode('utf-8')
    except Exception:
        return None


def _open_v2(secret: str, stored: str):
    try:
        token = stored[len(_PREFIX_V2):].encode('ascii')
        return _fernet(secret).decrypt(token).decode('utf-8')
    except (InvalidToken, ValueError, TypeError, Exception):
        return None


def _open_with(secret: str, stored: str):
    if stored.startswith(_PREFIX_V2):
        return _open_v2(secret, stored)
    if stored.startswith(_PREFIX_V1):
        return _open_v1(secret, stored)
    return None


def needs_reseal(stored) -> bool:
    """True when the row is plaintext or the retired v1 construction."""
    if not isinstance(stored, str) or not stored:
        return False
    return not stored.startswith(_PREFIX_V2)


def seal_json(secret: str, payload: dict) -> str:
    raw = json.dumps(payload, separators=(',', ':'), default=str).encode('utf-8')
    token = _fernet(secret).encrypt(raw).decode('ascii')
    return _PREFIX_V2 + token


def open_config(secret: str, stored, fallback=None):
    """Return the stored JSON text.

    Encrypted values are authenticated. Legacy plaintext JSON (no prefix)
    passes through. A failed MAC/token becomes ``{}`` so callers fail closed
    instead of raising into the dashboard.
    """
    if not isinstance(stored, str):
        return stored
    if stored.startswith(_PREFIX_V1) or stored.startswith(_PREFIX_V2):
        for material in (secret, fallback):
            if not material:
                continue
            opened = _open_with(material, stored)
            if opened is not None:
                return opened
        return '{}'
    return stored
