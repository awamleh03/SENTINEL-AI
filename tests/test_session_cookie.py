import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app import create_app
from modules.auth import DEMO_COOKIE, SESSION_COOKIE
from modules.database import db


class SessionCookieTests(unittest.TestCase):
    """HttpOnly session cookies authenticate the dashboard without a stored JWT."""

    @classmethod
    def setUpClass(cls):
        cls.app = create_app('test')
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            db.create_all()
            reg = cls.client.post('/api/auth/register', json={
                'username': 'cookieu', 'email': 'cookie@example.com', 'password': 'Password123'
            })
            assert reg.status_code == 201, reg.get_json()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.drop_all()

    def test_login_sets_httponly_session_cookie(self):
        client = self.app.test_client()
        resp = client.post('/api/auth/login', json={
            'username': 'cookieu', 'password': 'Password123'
        })
        self.assertEqual(resp.status_code, 200)
        self.assertIn('token', resp.get_json())
        cookie_header = ';'.join(resp.headers.getlist('Set-Cookie'))
        self.assertIn(SESSION_COOKIE, cookie_header)
        self.assertIn('HttpOnly', cookie_header)
        self.assertIn('SameSite=Lax', cookie_header)

        me = client.get('/api/auth/me')
        self.assertEqual(me.status_code, 200, me.get_json())
        self.assertEqual(me.get_json()['user']['username'], 'cookieu')

        bare = self.app.test_client()
        self.assertEqual(bare.get('/api/auth/me').status_code, 401)

    def test_logout_clears_cookie(self):
        client = self.app.test_client()
        client.post('/api/auth/login', json={
            'username': 'cookieu', 'password': 'Password123'
        })
        self.assertEqual(client.get('/api/auth/me').status_code, 200)
        out = client.post('/api/auth/logout')
        self.assertEqual(out.status_code, 200)
        self.assertEqual(client.get('/api/auth/me').status_code, 401)

    def test_demo_cookie_allows_scan_not_account(self):
        client = self.app.test_client()
        resp = client.post('/api/auth/demo')
        self.assertEqual(resp.status_code, 200)
        cookie_header = ';'.join(resp.headers.getlist('Set-Cookie'))
        self.assertIn(DEMO_COOKIE, cookie_header)
        self.assertIn('HttpOnly', cookie_header)
        self.assertEqual(client.get('/api/auth/me').status_code, 401)
        scan = client.post('/api/scanguard/analyze', json={'code': 'print(1)\n'})
        self.assertEqual(scan.status_code, 200, scan.get_json())

    def test_bearer_header_still_works(self):
        resp = self.client.post('/api/auth/login', json={
            'username': 'cookieu', 'password': 'Password123'
        })
        token = resp.get_json()['token']
        other = self.app.test_client()
        me = other.get('/api/auth/me', headers={'Authorization': 'Bearer ' + token})
        self.assertEqual(me.status_code, 200)

    def test_dashboard_csp_disallows_inline_scripts(self):
        resp = self.client.get('/dashboard')
        csp = resp.headers.get('Content-Security-Policy', '')
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn('unsafe-inline', csp.split('script-src')[1].split(';')[0])
        self.assertNotIn('cdn.tailwindcss.com', csp.split('script-src')[1].split(';')[0])
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("form-action 'self'", csp)
        html = resp.get_data(as_text=True)
        self.assertIn('/js/dashboard.js', html)
        self.assertNotRegex(html, r'<script(?![^>]*\bsrc=)')

    def test_landing_csp_disallows_formspree_and_tailwind(self):
        resp = self.client.get('/')
        csp = resp.headers.get('Content-Security-Policy', '')
        script = csp.split('script-src')[1].split(';')[0]
        self.assertNotIn('cdn.tailwindcss.com', script)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn('formspree.io', csp)
        self.assertIn("form-action 'self'", csp)
        html = resp.get_data(as_text=True)
        self.assertIn('/js/index.js', html)
        self.assertNotIn('cdn.tailwindcss.com', html)
        self.assertNotIn('formspree.io', html)
        self.assertNotIn('اطلب عرض سعر', html)
        self.assertNotIn('منصة ذكاء أمني', html)
        self.assertNotIn('الرصد الذكي للتهديدات', html)
        self.assertIn('منصة مراقبة أمنية', html)
        self.assertIn('رصد الطلبات المشبوهة', html)
        self.assertIn('مثال تنبيه بريد', html)
        self.assertNotIn('مثال تنبيه واتساب', html)
        self.assertNotIn('WhatsApp', html)
        js = self.client.get('/js/dashboard.js')
        self.assertEqual(js.status_code, 200)
