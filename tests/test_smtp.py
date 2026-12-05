import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app import create_app
from modules.database import db
from modules.notifications import send_system_email


class SmtpConfigTests(unittest.TestCase):
    """Password-reset mail uses ALERT_SMTP_* and fails closed when unset."""

    @classmethod
    def setUpClass(cls):
        cls.app = create_app('test')
        with cls.app.app_context():
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.drop_all()

    def setUp(self):
        self.app.config['NOTIFY_DRY_RUN'] = False
        self.app.config['ALERT_SMTP_HOST'] = ''
        self.app.config['ALERT_SMTP_USER'] = ''
        self.app.config['ALERT_SMTP_PASSWORD'] = ''
        self.app.config['ALERT_SMTP_FROM'] = ''
        self.app.config['ALERT_SMTP_USE_TLS'] = True

    def tearDown(self):
        self.app.config['NOTIFY_DRY_RUN'] = True

    def test_dry_run_skips_smtp(self):
        self.app.config['NOTIFY_DRY_RUN'] = True
        ok, err = send_system_email(self.app, 'ops@example.com', 's', 'b')
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_missing_host_fails_closed(self):
        ok, err = send_system_email(self.app, 'ops@example.com', 's', 'b')
        self.assertFalse(ok)
        self.assertEqual(err, 'delivery_failed')

    def test_send_uses_env_smtp_not_channel_host(self):
        self.app.config['ALERT_SMTP_HOST'] = 'smtp.example.invalid'
        self.app.config['ALERT_SMTP_PORT'] = 587
        self.app.config['ALERT_SMTP_USER'] = 'alerts@example.invalid'
        self.app.config['ALERT_SMTP_PASSWORD'] = 'smtp_example_not_real'
        self.app.config['ALERT_SMTP_FROM'] = 'alerts@example.invalid'

        smtp_cm = MagicMock()
        server = smtp_cm.__enter__.return_value
        with patch('modules.notifications.smtplib.SMTP', return_value=smtp_cm) as ctor:
            ok, err = send_system_email(self.app, 'user@example.com', 'Reset', 'token-body')
        self.assertTrue(ok, err)
        ctor.assert_called_once()
        self.assertEqual(ctor.call_args[0][0], 'smtp.example.invalid')
        server.starttls.assert_called_once()
        server.login.assert_called_once_with('alerts@example.invalid', 'smtp_example_not_real')
        server.sendmail.assert_called_once()
        sent_from, sent_to, _payload = server.sendmail.call_args[0]
        self.assertEqual(sent_from, 'alerts@example.invalid')
        self.assertEqual(sent_to, ['user@example.com'])

    def test_compose_file_passes_smtp_without_hardcoded_secrets(self):
        compose = os.path.join(os.path.dirname(__file__), '..', 'docker-compose.yml')
        with open(compose, encoding='utf-8') as fh:
            text = fh.read()
        self.assertIn('ALERT_SMTP_HOST=${ALERT_SMTP_HOST:-}', text)
        self.assertIn('ALERT_SMTP_PASSWORD=${ALERT_SMTP_PASSWORD:-}', text)
        self.assertNotIn('ALERT_SMTP_PASSWORD=sk_', text)
        self.assertIn('DATABASE_URL=${DATABASE_URL:-sqlite:////app/data/sentinel.db}', text)
