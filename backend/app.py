import os
import sys
import logging
import datetime
from logging.handlers import RotatingFileHandler

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask, jsonify, send_from_directory, request
from flask_cors import CORS
from werkzeug.routing import PathConverter

from backend.config import config_by_name
from modules.database import db, init_db, User, Scan, Alert, save_scan_record
from modules.auth import auth_bp, token_required, load_optional_user
from modules.docguard import docguard_bp
from modules.mailguard import mailguard_bp
from modules.sysguard import sysguard_bp
from modules.camguard import camguard_bp
from modules.scanguard import scanguard_bp
from modules.sites import sites_bp
from modules.events import events_bp, get_client_ip
from modules.notifications import notifications_bp
from modules.policies import policies_bp
from modules.ratelimit import ratelimit_bp
from modules.botguard import botguard_bp
from modules.acl import acl_bp
import os
from dotenv import load_dotenv
load_dotenv()

# تحميل متغيرات البيئة من ملف .env الموجود في الجذر
load_dotenv()

def _setup_logging(app):
    log_dir = app.config.get('LOG_DIR')
    if log_dir and not os.path.exists(log_dir):
        try:
            os.makedirs(log_dir, exist_ok=True)
        except Exception:
            log_dir = None
    if not app.debug:
        root = logging.getLogger()
        root.setLevel(logging.INFO)
        fmt = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        console = logging.StreamHandler()
        console.setFormatter(fmt)
        if log_dir:
            file_handler = RotatingFileHandler(
                os.path.join(log_dir, 'sentinel_ai.log'),
                maxBytes=10 * 1024 * 1024,
                backupCount=5,
                encoding='utf-8'
            )
            file_handler.setFormatter(fmt)
            file_handler.setLevel(logging.INFO)
            if not any(isinstance(h, RotatingFileHandler) for h in root.handlers):
                root.addHandler(file_handler)
        if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, RotatingFileHandler) for h in root.handlers):
            root.addHandler(console)
        app.logger.handlers = root.handlers
    app.logger.info(f"SENTINEL-AI starting. ENV={os.environ.get('FLASK_ENV')}. DEBUG={app.debug}")


def _register_blueprints(app):
    app.register_blueprint(auth_bp)
    app.register_blueprint(docguard_bp)
    app.register_blueprint(mailguard_bp)
    app.register_blueprint(sysguard_bp)
    app.register_blueprint(camguard_bp)
    app.register_blueprint(scanguard_bp)
    app.register_blueprint(sites_bp)
    app.register_blueprint(events_bp)
    app.register_blueprint(notifications_bp)
    app.register_blueprint(policies_bp)
    app.register_blueprint(ratelimit_bp)
    app.register_blueprint(botguard_bp)
    app.register_blueprint(acl_bp)
    app.logger.info(f"Registered blueprints: "
                    f"{[bp.name for bp in (auth_bp, docguard_bp, mailguard_bp, sysguard_bp, camguard_bp, scanguard_bp, sites_bp, events_bp, notifications_bp, policies_bp, ratelimit_bp, botguard_bp, acl_bp)]}")


class _FrontendPathConverter(PathConverter):
    """Path converter for the single-page frontend fallback.

    Excludes the ``/api`` namespace so the catch-all route never matches API
    URLs. Without this exclusion ``GET /api/...`` (for an endpoint that only
    accepts another method) would be answered with the HTML shell and a 200
    instead of the correct 405, and unknown API paths would fall back to the
    shell instead of 404.
    """

    regex = r"(?!api(?:/|$))[^/].*?"


def _register_frontend_routes(app):
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    frontend_dir = os.path.join(base_dir, 'frontend')

    app.url_map.converters['frontend_path'] = _FrontendPathConverter

    @app.route('/')
    def serve_index():
        return send_from_directory(frontend_dir, 'index.html')

    @app.route('/dashboard')
    def serve_dashboard():
        return send_from_directory(frontend_dir, 'dashboard.html')

    @app.route('/<frontend_path:filename>')
    def serve_static_frontend(filename):
        safe_path = os.path.normpath(os.path.join(frontend_dir, filename))
        if not safe_path.startswith(os.path.normpath(frontend_dir) + os.sep) and safe_path != os.path.normpath(frontend_dir):
            return jsonify({'error': 'Invalid path'}), 400
        if os.path.isfile(safe_path):
            return send_from_directory(frontend_dir, filename)
        return send_from_directory(frontend_dir, 'index.html')


def _register_api_utility_routes(app):
    @app.route('/api/')
    @app.route('/api/health')
    def health_check():
        return jsonify({'status': 'ok', 'service': 'SENTINEL-AI'}), 200

    @app.route('/api/scans', methods=['GET'])
    @token_required
    def list_scans():
        page = request.args.get('page', 1, type=int)
        per_page = min(request.args.get('per_page', 20, type=int), 100)
        module_filter = request.args.get('module')
        min_risk = request.args.get('min_risk', type=float)
        site_filter = request.args.get('site_id', type=int)
        # Isolation: only the authenticated account's records are visible.
        q = Scan.query.filter(Scan.user_id == request.current_user.id)
        if module_filter:
            q = q.filter(Scan.module == module_filter)
        if min_risk is not None:
            q = q.filter(Scan.risk_score >= min_risk)
        if site_filter is not None:
            q = q.filter(Scan.site_id == site_filter)
        q = q.order_by(Scan.created_at.desc())
        scans = q.paginate(page=page, per_page=per_page, error_out=False)
        return jsonify({
            'scans': [s.to_dict() for s in scans.items],
            'total': scans.total,
            'page': page,
            'per_page': per_page
        }), 200

    @app.route('/api/scans/<int:scan_id>', methods=['GET'])
    @token_required
    def get_scan(scan_id):
        scan = Scan.query.filter_by(id=scan_id, user_id=request.current_user.id).first()
        if not scan:
            return jsonify({'error': 'Scan not found'}), 404
        return jsonify(scan.to_dict()), 200

    @app.route('/api/alerts', methods=['GET'])
    @token_required
    def list_alerts():
        page = request.args.get('page', 1, type=int)
        per_page = min(request.args.get('per_page', 30, type=int), 200)
        severity = request.args.get('severity')
        unread_only = request.args.get('unread_only', 'false').lower() == 'true'
        source = request.args.get('source')
        # Isolation: only the authenticated account's alerts are visible.
        q = Alert.query.filter(Alert.user_id == request.current_user.id)
        if severity:
            q = q.filter(Alert.severity == severity)
        if unread_only:
            q = q.filter(Alert.is_read == False)
        if source:
            q = q.filter(Alert.source == source)
        q = q.order_by(Alert.created_at.desc())
        alerts = q.paginate(page=page, per_page=per_page, error_out=False)
        unread_count = Alert.query.filter(
            Alert.user_id == request.current_user.id, Alert.is_read == False
        ).count()
        return jsonify({
            'alerts': [a.to_dict() for a in alerts.items],
            'total': alerts.total,
            'unread_count': unread_count,
            'page': page,
            'per_page': per_page
        }), 200

    @app.route('/api/alerts/<int:alert_id>/read', methods=['POST'])
    @token_required
    def mark_alert_read(alert_id):
        alert = Alert.query.filter_by(id=alert_id, user_id=request.current_user.id).first()
        if not alert:
            return jsonify({'error': 'Alert not found'}), 404
        alert.is_read = True
        db.session.commit()
        return jsonify({'message': 'Alert marked as read', 'alert': alert.to_dict()}), 200

    @app.route('/api/dashboard/summary', methods=['GET'])
    @token_required
    def dashboard_summary():
        try:
            uid = request.current_user.id
            user_scans = Scan.query.filter(Scan.user_id == uid)
            user_alerts = Alert.query.filter(Alert.user_id == uid)
            total_scans = user_scans.count()
            scans_24h = user_scans.filter(Scan.created_at >= datetime.datetime.utcnow() - datetime.timedelta(hours=24)).count()
            high_risk_scans = user_scans.filter(Scan.risk_score >= 40).count()
            critical_scans = user_scans.filter(Scan.risk_score >= 70).count()
            unread_alerts = user_alerts.filter(Alert.is_read == False).count()
            high_severity_alerts = user_alerts.filter(Alert.severity.in_(['high', 'critical'])).count()
            by_module = db.session.query(
                Scan.module,
                db.func.count(Scan.id),
                db.func.avg(Scan.risk_score),
                db.func.max(Scan.risk_score)
            ).filter(Scan.user_id == uid).group_by(Scan.module).all()
            module_stats = []
            for m in by_module:
                module_stats.append({
                    'module': m[0],
                    'scan_count': m[1],
                    'avg_risk': round(float(m[2] or 0), 2),
                    'max_risk': round(float(m[3] or 0), 2)
                })
            recent_scans = user_scans.order_by(Scan.created_at.desc()).limit(10).all()
            recent_alerts = user_alerts.order_by(Alert.created_at.desc()).limit(10).all()
            payload = {
                'scans': {
                    'total': total_scans,
                    'last_24h': scans_24h,
                    'high_risk': high_risk_scans,
                    'critical': critical_scans
                },
                'alerts': {
                    'unread': unread_alerts,
                    'high_severity': high_severity_alerts
                },
                'by_module': module_stats,
                'recent_scans': [s.to_dict() for s in recent_scans],
                'recent_alerts': [a.to_dict() for a in recent_alerts]
            }
            # Total user count is administrative data; only expose to admins.
            if request.current_user.is_admin:
                payload['users'] = {'total': User.query.count()}
            return jsonify(payload), 200
        except Exception as e:
            app.logger.exception('Dashboard summary failed')
            return jsonify({'error': 'Summary failed'}), 500


def _register_error_handlers(app):
    @app.errorhandler(400)
    def bad_request(e):
        return jsonify({'error': 'Bad request'}), 400

    @app.errorhandler(401)
    def unauthorized(e):
        return jsonify({'error': 'Unauthorized'}), 401

    @app.errorhandler(403)
    def forbidden(e):
        return jsonify({'error': 'Forbidden'}), 403

    @app.errorhandler(404)
    def not_found(e):
        if request.path.startswith('/api/'):
            return jsonify({'error': 'API endpoint not found'}), 404
        return e

    @app.errorhandler(413)
    def payload_too_large(e):
        return jsonify({'error': 'Request payload too large'}), 413

    @app.errorhandler(500)
    def internal_error(e):
        app.logger.exception('Internal server error: %s', str(e))
        return jsonify({'error': 'Internal server error'}), 500


def _require_production_secrets(config_name, config):
    if config_name != 'prod':
        return
    for name in ('SECRET_KEY', 'JWT_SECRET_KEY'):
        value = getattr(config, name, None)
        if not isinstance(value, str) or len(value) < 32:
            raise RuntimeError(
                f'{name} must be set to a random value of at least 32 characters'
            )


def _normalize_config_name(config_name):
    """Map an env/alias value to a known config. Unknown names become prod.

    Local ``python backend/app.py`` still passes ``dev`` explicitly. Gunicorn
    and any unset FLASK_ENV use production so DEBUG cannot turn on by accident.
    """
    if config_name is None:
        config_name = os.environ.get('FLASK_ENV') or 'prod'
    key = str(config_name).strip().lower()
    mapping = {
        'prod': 'prod',
        'production': 'prod',
        'dev': 'dev',
        'development': 'dev',
        'test': 'test',
        'testing': 'test',
    }
    return mapping.get(key, 'prod')


def create_app(config_name=None):
    config_name = _normalize_config_name(config_name)
    config = config_by_name[config_name]
    _require_production_secrets(config_name, config)

    app = Flask(__name__,
                static_folder=None,
                template_folder=None)
    app.config.from_object(config)

    upload_dir = app.config.get('UPLOAD_FOLDER')
    if upload_dir:
        os.makedirs(upload_dir, exist_ok=True)

    _setup_logging(app)

    CORS(app, resources={r'/api/*': {
        'origins': app.config.get('CORS_ORIGINS') or [],
        'supports_credentials': False,
        'expose_headers': ['Content-Length', 'Content-Type'],
        'allow_headers': ['Content-Type', 'Authorization', 'X-Requested-With', 'X-API-Key']
    }})
    app.config['CORS_HEADERS'] = 'Content-Type'

    db.init_app(app)
    init_db(app)

    _register_blueprints(app)
    _register_frontend_routes(app)
    _register_api_utility_routes(app)
    _register_error_handlers(app)

    @app.before_request
    def _log_request():
        if request.path.startswith('/api/'):
            # get_client_ip() honours the trusted-proxy configuration instead of
            # blindly trusting forwarded headers.
            app.logger.info(f"{request.method} {request.path} from {get_client_ip()}")

    @app.before_request
    def _attach_optional_user():
        # Soft attribution: set request.current_user when a valid token is
        # present, without blocking anonymous scanner usage.
        if request.path.startswith('/api/'):
            try:
                user = load_optional_user()
                if user is not None:
                    request.current_user = user
            except Exception:
                pass

    @app.after_request
    def _security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        path = request.path or ''
        script_src = "'self'"
        form_action = "'self'"
        if path in ('/', '/index.html'):
            # Landing page still loads the Tailwind CDN and posts quotes to
            # Formspree; dashboard and auth pages use local scripts only.
            script_src = "'self' https://cdn.tailwindcss.com"
            form_action = "'self' https://formspree.io"
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            f"script-src {script_src}; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "object-src 'none'; "
            f"form-action {form_action}"
        )
        if request.is_secure:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        return response

    if not app.config.get('TESTING') and not app.config.get('ALERT_SMTP_HOST'):
        app.logger.warning(
            'ALERT_SMTP_HOST is unset; password-reset and email-channel mail will not be sent'
        )

    app.logger.info("SENTINEL-AI app created successfully.")
    return app


if __name__ == '__main__':
    app = create_app(os.environ.get('FLASK_ENV', 'dev'))
    app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False)
