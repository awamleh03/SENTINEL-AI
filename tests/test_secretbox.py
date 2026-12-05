import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app import create_app
from modules.database import db, NotificationChannel
from modules.secretbox import needs_reseal, open_config, seal_json, seal_secret


def _legacy_v1_seal(secret, payload):
    raw = json.dumps(payload, separators=(',', ':'), default=str).encode('utf-8')
    key = hashlib.sha256((secret or '').encode('utf-8')).digest()
    nonce = secrets.token_bytes(16)
    out = bytearray()
    counter = 0
    while len(out) < len(raw):
        out.extend(hmac.new(key, nonce + counter.to_bytes(4, 'big'), hashlib.sha256).digest())
        counter += 1
    stream = bytes(out[:len(raw)])
    ciphertext = bytes(a ^ b for a, b in zip(raw, stream))
    mac = hmac.new(key, b'seal' + nonce + ciphertext, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(nonce + mac + ciphertext).decode('ascii')
    return 'enc:v1:' + blob


class SecretboxTests(unittest.TestCase):

    def test_roundtrip_v2(self):
        payload = {'bot_token': '12345:AAAAAAAAAAAAAAAAAAAA', 'chat_id': '99'}
        sealed = seal_json('unit-test-seal-key-not-real-32ch!!', payload)
        self.assertTrue(sealed.startswith('enc:v2:'))
        opened = json.loads(open_config('unit-test-seal-key-not-real-32ch!!', sealed))
        self.assertEqual(opened, payload)

    def test_wrong_key_fails_closed(self):
        sealed = seal_json('correct-key-not-a-real-secret-ok!', {'access_token': 'AAAA'})
        self.assertEqual(open_config('wrong-key-not-a-real-secret-ok!!', sealed), '{}')

    def test_legacy_v1_still_opens(self):
        payload = {'access_token': 'WA_TOKEN_EXAMPLE_VALUE_XX', 'phone_number_id': '1', 'to_number': '966500000000'}
        stored = _legacy_v1_seal('legacy-secret-not-real-32chars!!', payload)
        self.assertTrue(stored.startswith('enc:v1:'))
        opened = json.loads(open_config('legacy-secret-not-real-32chars!!', stored))
        self.assertEqual(opened, payload)

    def test_plaintext_legacy_passes_through(self):
        raw = json.dumps({'to_address': 'ops@example.com'})
        self.assertEqual(open_config('any', raw), raw)

    def test_v1_opens_via_fallback_secret(self):
        payload = {'webhook_url': 'https://hooks.slack.com/services/EXAMPLE'}
        stored = _legacy_v1_seal('old-flask-secret-not-real-32ch!', payload)
        opened = json.loads(open_config('new-seal-key-not-real-32chars!!', stored,
                                        fallback='old-flask-secret-not-real-32ch!'))
        self.assertEqual(opened, payload)

    def test_needs_reseal(self):
        self.assertTrue(needs_reseal(json.dumps({'a': 1})))
        self.assertTrue(needs_reseal(_legacy_v1_seal('k', {'a': 1})))
        self.assertFalse(needs_reseal(seal_json('k', {'a': 1})))
        self.assertFalse(needs_reseal(''))
        self.assertFalse(needs_reseal(None))


class ChannelResealTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app('test')
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            db.create_all()
            resp = cls.client.post('/api/auth/register', json={
                'username': 'sealuser', 'email': 'seal@example.com', 'password': 'Password123'
            })
            assert resp.status_code == 201, resp.get_json()
            cls.token = resp.get_json()['token']

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.drop_all()

    def test_api_write_uses_v2_and_hides_secret(self):
        resp = self.client.post('/api/notifications/channels', headers={
            'Authorization': 'Bearer ' + self.token
        }, json={
            'channel_type': 'telegram',
            'name': 'ops tg',
            'config': {'bot_token': '12345:AAAAAAAAAAAAAAAAAAAA', 'chat_id': '42'}
        })
        self.assertEqual(resp.status_code, 201, resp.get_json())
        body = json.dumps(resp.get_json())
        self.assertNotIn('AAAAAAAAAAAAAAAAAAAA', body)
        channel_id = resp.get_json()['channel']['id']
        with self.app.app_context():
            row = db.session.get(NotificationChannel, channel_id)
            self.assertTrue(row.config.startswith('enc:v2:'))
            parsed = row._parsed_config()
            self.assertEqual(parsed.get('chat_id'), '42')
            self.assertTrue(parsed.get('bot_token'))

    def test_upgrade_rewrites_v1_and_plaintext(self):
        from modules.database import _upgrade_notification_channel_secrets
        with self.app.app_context():
            user_id = db.session.execute(db.text('SELECT id FROM users LIMIT 1')).scalar()
            secret = seal_secret(self.app.config)
            v1 = NotificationChannel(
                user_id=user_id, channel_type='slack', name='legacy-v1',
                config=_legacy_v1_seal(secret, {
                    'webhook_url': 'https://hooks.slack.com/services/LEGACY-V1-TOKEN'
                }),
            )
            plain = NotificationChannel(
                user_id=user_id, channel_type='email', name='legacy-plain',
                config=json.dumps({'to_address': 'ops@example.com'}),
            )
            db.session.add_all([v1, plain])
            db.session.commit()
            v1_id, plain_id = v1.id, plain.id
            _upgrade_notification_channel_secrets(self.app)
            v1 = db.session.get(NotificationChannel, v1_id)
            plain = db.session.get(NotificationChannel, plain_id)
            self.assertTrue(v1.config.startswith('enc:v2:'))
            self.assertTrue(plain.config.startswith('enc:v2:'))
            self.assertIn('LEGACY-V1-TOKEN', v1._parsed_config().get('webhook_url', ''))
            self.assertEqual(plain._parsed_config().get('to_address'), 'ops@example.com')
            public = v1.to_public_dict()
            self.assertNotIn('LEGACY-V1-TOKEN', json.dumps(public))
            self.assertTrue(public['has_secret']['webhook_url'])
