"""Platform API rate limit, shared across gunicorn workers via the database.

This is separate from the per-site rate limits customers configure. Tests turn
it off via API_RATE_LIMIT_ENABLED. A limiter error never blocks the request
(the dashboard stays up); it is logged and the call is allowed.
"""
import hashlib
import time

from flask import current_app, jsonify
from sqlalchemy.exc import IntegrityError

from modules.database import db, ApiRateBucket


def caller_key():
    """Rate-limit key: the signed-in user, or the client IP for a demo scan."""
    from flask import request
    user = getattr(request, 'current_user', None)
    if user is not None and getattr(user, 'id', None) is not None:
        return f'user:{user.id}'
    try:
        from modules.events import get_client_ip
        ip = get_client_ip()
    except Exception:
        ip = getattr(request, 'remote_addr', None)
    return f'ip:{ip or "unknown"}'


def _bucket_key(scope, identity):
    return hashlib.sha256(f'{scope}\0{identity}'.encode('utf-8')).hexdigest()


def enforce(scope, limit, window_seconds, identity):
    """Return a 429 response when ``identity`` is over ``limit``, else None."""
    if not current_app.config.get('API_RATE_LIMIT_ENABLED', True):
        return None
    try:
        now = int(time.time())
        window = int(window_seconds) or 1
        window_start = now - (now % window)
        key = _bucket_key(scope, identity)
        filt = dict(bucket_key=key, window_start=window_start)

        updated = db.session.query(ApiRateBucket).filter_by(**filt).update(
            {ApiRateBucket.count: ApiRateBucket.count + 1},
            synchronize_session=False,
        )
        if not updated:
            db.session.add(ApiRateBucket(count=1, **filt))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            db.session.query(ApiRateBucket).filter_by(**filt).update(
                {ApiRateBucket.count: ApiRateBucket.count + 1},
                synchronize_session=False,
            )
            db.session.commit()

        row = ApiRateBucket.query.filter_by(**filt).first()
        count = row.count if row else 1
        if count > int(limit):
            return jsonify({'error': 'Too many requests'}), 429
    except Exception:
        db.session.rollback()
        try:
            current_app.logger.exception('API rate limit check failed; allowing request')
        except Exception:
            pass
    return None
