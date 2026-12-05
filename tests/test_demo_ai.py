import json
import os
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app import create_app
from modules.database import db

_FAKE_AI_KEY = 'sk-test-not-a-real-openai-key-xxxxx'


class DemoTokenSkipsAiTests(unittest.TestCase):
    """Guest demo scans must keep working on rules, never call paid AI APIs."""

    @classmethod
    def setUpClass(cls):
        cls.app = create_app('test')
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            db.create_all()
            demo = cls.client.post('/api/auth/demo')
            assert demo.status_code == 200, demo.get_json()
            cls.demo_headers = {'Authorization': 'Bearer ' + demo.get_json()['token']}
            user = cls.client.post('/api/auth/register', json={
                'username': 'aiuser', 'email': 'ai@example.com', 'password': 'Password123'
            })
            assert user.status_code == 201, user.get_json()
            cls.user_headers = {'Authorization': 'Bearer ' + user.get_json()['token']}

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.drop_all()

    def test_demo_mailguard_does_not_call_ai(self):
        with patch.dict(os.environ, {'OPENAI_API_KEY': _FAKE_AI_KEY}):
            with patch('modules.mailguard.requests.post') as mock_post:
                resp = self.client.post('/api/mailguard/classify', headers=self.demo_headers, json={
                    'sender': 'team@company.com',
                    'subject': 'Weekly status',
                    'body': 'Hi team, meeting notes attached. Regards.'
                })
                self.assertEqual(resp.status_code, 200, resp.get_json())
                self.assertIn('classification', resp.get_json())
                mock_post.assert_not_called()

    def test_demo_scanguard_does_not_call_ai(self):
        with patch.dict(os.environ, {'OPENAI_API_KEY': _FAKE_AI_KEY}):
            with patch('modules.scanguard.requests.post') as mock_post:
                resp = self.client.post('/api/scanguard/analyze', headers=self.demo_headers, json={
                    'code': 'print("hello")\n'
                })
                self.assertEqual(resp.status_code, 200, resp.get_json())
                self.assertIn('risk_score', resp.get_json())
                mock_post.assert_not_called()

    def test_signed_in_mailguard_may_call_ai(self):
        payload = {
            'classification': 'Safe',
            'risk_score': 4,
            'confidence_score': 4,
            'reasoning': 'benign',
        }
        fake = Mock()
        fake.status_code = 200
        fake.json.return_value = {'choices': [{'message': {'content': json.dumps(payload)}}]}
        with patch.dict(os.environ, {'OPENAI_API_KEY': _FAKE_AI_KEY}):
            with patch('modules.mailguard.requests.post', return_value=fake) as mock_post:
                resp = self.client.post('/api/mailguard/classify', headers=self.user_headers, json={
                    'sender': 'team@company.com',
                    'subject': 'Weekly status',
                    'body': 'Hi team, meeting notes attached. Regards.'
                })
                self.assertEqual(resp.status_code, 200, resp.get_json())
                mock_post.assert_called()
                self.assertEqual(resp.get_json()['classification'], 'Safe')
                self.assertEqual(resp.get_json().get('ai_reasoning'), 'benign')
