"""Seal notification config at rest without an extra crypto dependency.

The construction is HMAC-SHA256 in counter mode plus an encrypt-then-MAC tag.
Legacy rows that are still plain JSON keep working: only values with the
``enc:v1:`` prefix are decrypted.
"""
import base64
import hashlib
import hmac
import json
import secrets

_PREFIX = 'enc:v1:'


def _key(material: str) -> bytes:
    return hashlib.sha256((material or '').encode('utf-8')).digest()


def _stream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(key, nonce + counter.to_bytes(4, 'big'), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def seal_json(secret: str, payload: dict) -> str:
    raw = json.dumps(payload, separators=(',', ':'), default=str).encode('utf-8')
    key = _key(secret)
    nonce = secrets.token_bytes(16)
    stream = _stream(key, nonce, len(raw))
    ciphertext = bytes(a ^ b for a, b in zip(raw, stream))
    mac = hmac.new(key, b'seal' + nonce + ciphertext, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(nonce + mac + ciphertext).decode('ascii')
    return _PREFIX + blob


def open_config(secret: str, stored):
    """Return the stored JSON text. Plaintext legacy values pass through."""
    if not isinstance(stored, str) or not stored.startswith(_PREFIX):
        return stored
    try:
        blob = base64.urlsafe_b64decode(stored[len(_PREFIX):].encode('ascii'))
        nonce, mac, ciphertext = blob[:16], blob[16:48], blob[48:]
        key = _key(secret)
        expected = hmac.new(key, b'seal' + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            return '{}'
        stream = _stream(key, nonce, len(ciphertext))
        raw = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return raw.decode('utf-8')
    except Exception:
        return '{}'
