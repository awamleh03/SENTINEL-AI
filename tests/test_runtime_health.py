"""End-to-end check: scanners return results, events log, alerts dispatch."""
import os
import sys
import json
import unittest
from io import BytesIO

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app import create_app
from modules.database import (
    db, User, Alert, Scan, SecurityEvent,
    NotificationChannel, NotificationLog, NotificationAggregate,
)

TINY_PNG = (
    b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x08\x00\x00\x00\x08'
    b'\x08\x02\x00\x00\x00K\xd3\xf6\xd4\x00\x00\x00\x1aIDATx\x9cc\xf8\xcf'
    b'\xc0\xc0\xc0\xf0\x1f\x04\x18\x18\x18\xfe\x03\x01\x03\x03\x00\x1b\x0e'
    b'\x03\x01\x9a\x1c\x1d\xf1\x00\x00\x00\x00IEND\xaeB`\x82'
)

PHISH_TEXT = (
    'URGENT: Click http://paypal-login.xyz to verify your account now! '
    'Enter password and credit card 4532015112830366 to avoid account closure.'
)
PHISH_MAIL = {
    'sender': 'noreply@bank-security-alert.xyz',
    'subject': 'Immediate action required: account suspended',
    'body': (
        'Dear Customer, your account has been compromised. Click http://verify-account.xyz '
        'to reset your password within 24 hours or your account will be terminated. '
        'Free money prize winner lottery click here act now verify login.'
    ),
}
INJECT_CODE = "SELECT * FROM users WHERE id=1 OR 1=1; DROP TABLE users; <script>alert(1)</script>"


def _register(client, username, email, password='Password123'):
    resp = client.post('/api/auth/register', json={
        'username': username, 'email': email, 'password': password
    })
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()['token']


def _auth(token):
    return {'Authorization': f'Bearer {token}'}


class RuntimeHealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app('test')
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            db.create_all()
            cls.token = _register(cls.client, 'healthuser', 'health@example.com')
            admin_token = _register(cls.client, 'healthadmin', 'healthadmin@example.com')
            admin = User.query.filter_by(username='healthadmin').first()
            admin.is_admin = True
            db.session.commit()
            cls.admin_token = admin_token

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.drop_all()

    def setUp(self):
        self.assertTrue(self.app.config.get('NOTIFY_DRY_RUN'))
        with self.app.app_context():
            NotificationLog.query.delete()
            NotificationAggregate.query.delete()
            NotificationChannel.query.delete()
            Alert.query.delete()
            Scan.query.delete()
            SecurityEvent.query.delete()
            db.session.commit()
            user_id = User.query.filter_by(username='healthuser').first().id
            ch = NotificationChannel(
                user_id=user_id,
                channel_type='email',
                name='ops',
                config=json.dumps({'to_address': 'ops@example.com'}),
                min_severity='medium',
                is_enabled=True,
                is_verified=True,
            )
            db.session.add(ch)
            db.session.commit()

    def test_docguard_returns_result_and_notifies(self):
        resp = self.client.post('/api/docguard/scan', headers=_auth(self.token), json={
            'text': PHISH_TEXT, 'filename': 'phish.txt'
        })
        self.assertEqual(resp.status_code, 200, resp.get_json())
        data = resp.get_json()
        self.assertIn('risk_score', data)
        self.assertGreaterEqual(data['risk_score'], 40)
        scans = self.client.get('/api/scans', headers=_auth(self.token)).get_json()
        self.assertGreaterEqual(scans['total'], 1)
        alerts = self.client.get('/api/alerts', headers=_auth(self.token)).get_json()
        self.assertGreaterEqual(alerts['total'], 1)
        events = self.client.get('/api/events', headers=_auth(self.token)).get_json()
        self.assertTrue(any(e['event_type'] == 'scan' for e in events['events']))
        logs = self.client.get('/api/notifications/log', headers=_auth(self.token)).get_json()
        self.assertGreaterEqual(logs['total'], 1)
        self.assertEqual(logs['logs'][0]['status'], 'sent')

    def test_mailguard_returns_result_and_notifies(self):
        resp = self.client.post('/api/mailguard/classify', headers=_auth(self.token), json=PHISH_MAIL)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        data = resp.get_json()
        self.assertIn('classification', data)
        self.assertIn('risk_score', data)
        self.assertGreaterEqual(data['risk_score'], 40)
        alerts = self.client.get('/api/alerts', headers=_auth(self.token)).get_json()
        self.assertGreaterEqual(alerts['total'], 1)
        logs = self.client.get('/api/notifications/log', headers=_auth(self.token)).get_json()
        self.assertGreaterEqual(logs['total'], 1)
        self.assertEqual(logs['logs'][0]['status'], 'sent')

    def test_scanguard_returns_result_and_notifies(self):
        resp = self.client.post('/api/scanguard/analyze', headers=_auth(self.token), json={
            'text': INJECT_CODE, 'filename': 'probe.py'
        })
        self.assertEqual(resp.status_code, 200, resp.get_json())
        data = resp.get_json()
        self.assertIn('risk_score', data)
        self.assertGreaterEqual(data['risk_score'], 40)
        logs = self.client.get('/api/notifications/log', headers=_auth(self.token)).get_json()
        self.assertGreaterEqual(logs['total'], 1)

    def test_camguard_returns_result(self):
        png = TINY_PNG
        try:
            import cv2
            import numpy as np
            ok, buf = cv2.imencode('.png', np.zeros((32, 32, 3), dtype=np.uint8))
            if ok:
                png = buf.tobytes()
        except Exception:
            pass
        resp = self.client.post(
            '/api/camguard/analyze',
            headers=_auth(self.token),
            data={'frame': (BytesIO(png), 'frame.png')},
        )
        self.assertEqual(resp.status_code, 200, resp.get_json())
        data = resp.get_json()
        self.assertIn('risk_score', data)
        self.assertIn('scan_id', data)

    def test_sysguard_admin_returns_status(self):
        resp = self.client.get('/api/sysguard/status', headers=_auth(self.admin_token))
        self.assertEqual(resp.status_code, 200, resp.get_json())
        data = resp.get_json()
        self.assertIn('risk_score', data)
        self.assertIn('cpu', data)

    def test_sysguard_regular_user_is_forbidden(self):
        resp = self.client.get('/api/sysguard/status', headers=_auth(self.token))
        self.assertEqual(resp.status_code, 403)

    def test_botguard_suspicious_logs_event_and_notifies(self):
        site = self.client.post('/api/sites', headers=_auth(self.token), json={'name': 'health-site'})
        self.assertEqual(site.status_code, 201, site.get_json())
        site_id = site.get_json()['site']['id']
        headers = {
            'User-Agent': '', 'Accept': '', 'Accept-Language': '', 'Referer': '',
        }
        headers.update(_auth(self.token))
        resp = self.client.post('/api/botguard/evaluate', headers=headers, json={
            'site_id': site_id, 'path': '/login', 'method': 'GET'
        })
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertTrue(resp.get_json()['result']['suspicious'])
        events = self.client.get('/api/events', headers=_auth(self.token)).get_json()
        self.assertTrue(any(e['event_type'] == 'bot_suspected' for e in events['events']))
        logs = self.client.get('/api/notifications/log', headers=_auth(self.token)).get_json()
        self.assertGreaterEqual(logs['total'], 1)
        self.assertEqual(logs['logs'][0]['status'], 'sent')

    def test_safe_mail_does_not_notify(self):
        resp = self.client.post('/api/mailguard/classify', headers=_auth(self.token), json={
            'sender': 'team@company.com',
            'subject': 'Weekly status update',
            'body': 'Hi team, here is our weekly update report. Meeting Tuesday. Regards.',
        })
        self.assertEqual(resp.status_code, 200)
        self.assertLess(resp.get_json()['risk_score'], 40)
        logs = self.client.get('/api/notifications/log', headers=_auth(self.token)).get_json()
        self.assertEqual(logs['total'], 0)


if __name__ == '__main__':
    unittest.main()
