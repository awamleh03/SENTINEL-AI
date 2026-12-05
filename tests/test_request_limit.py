import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app import create_app
from modules.database import db, ApiRateBucket
from modules.request_limit import enforce


class PlatformRateLimitTests(unittest.TestCase):
    """The platform limiter is stored in the database so workers share it."""

    @classmethod
    def setUpClass(cls):
        cls.app = create_app('test')
        cls.app.config['API_RATE_LIMIT_ENABLED'] = True
        with cls.app.app_context():
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.drop_all()

    def setUp(self):
        self.app.config['API_RATE_LIMIT_ENABLED'] = True
        with self.app.app_context():
            ApiRateBucket.query.delete()
            db.session.commit()

    def test_allows_up_to_limit_then_429(self):
        with self.app.app_context():
            for _ in range(3):
                self.assertIsNone(enforce('login', 3, 60, 'ip:1.1.1.1'))
            blocked = enforce('login', 3, 60, 'ip:1.1.1.1')
            self.assertIsNotNone(blocked)
            self.assertEqual(blocked[1], 429)
            self.assertEqual(blocked[0].get_json()['error'], 'Too many requests')

    def test_identities_are_isolated(self):
        with self.app.app_context():
            for _ in range(3):
                self.assertIsNone(enforce('login', 3, 60, 'ip:1.1.1.1'))
            self.assertIsNone(enforce('login', 3, 60, 'ip:2.2.2.2'))

    def test_stores_hash_not_raw_identity(self):
        with self.app.app_context():
            enforce('login', 10, 60, 'ip:203.0.113.9')
            rows = ApiRateBucket.query.all()
            self.assertEqual(len(rows), 1)
            self.assertEqual(len(rows[0].bucket_key), 64)
            self.assertNotIn('203.0.113.9', rows[0].bucket_key)

    def test_disabled_in_config(self):
        self.app.config['API_RATE_LIMIT_ENABLED'] = False
        with self.app.app_context():
            for _ in range(5):
                self.assertIsNone(enforce('login', 1, 60, 'ip:1.1.1.1'))
            self.assertEqual(ApiRateBucket.query.count(), 0)
