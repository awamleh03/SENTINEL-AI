import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app import _normalize_config_name, create_app
from backend.config import ProductionConfig


class ConfigBootTests(unittest.TestCase):

    def test_unset_and_unknown_env_are_production(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('FLASK_ENV', None)
            self.assertEqual(_normalize_config_name(None), 'prod')
        self.assertEqual(_normalize_config_name(''), 'prod')
        self.assertEqual(_normalize_config_name('staging'), 'prod')
        self.assertEqual(_normalize_config_name('production'), 'prod')
        self.assertEqual(_normalize_config_name('development'), 'dev')
        self.assertEqual(_normalize_config_name('testing'), 'test')

    def test_wsgi_defaults_to_prod(self):
        wsgi_path = os.path.join(os.path.dirname(__file__), '..', 'backend', 'wsgi.py')
        with open(wsgi_path, encoding='utf-8') as fh:
            source = fh.read()
        self.assertIn("create_app(os.environ.get('FLASK_ENV', 'prod'))", source)
        self.assertNotIn("create_app(os.environ.get('FLASK_ENV', 'dev'))", source)

    def test_production_refuses_missing_secrets(self):
        old_secret = ProductionConfig.SECRET_KEY
        old_jwt = ProductionConfig.JWT_SECRET_KEY
        ProductionConfig.SECRET_KEY = None
        ProductionConfig.JWT_SECRET_KEY = None
        try:
            with self.assertRaises(RuntimeError):
                create_app('prod')
        finally:
            ProductionConfig.SECRET_KEY = old_secret
            ProductionConfig.JWT_SECRET_KEY = old_jwt

    def test_local_main_still_defaults_to_dev(self):
        app_path = os.path.join(os.path.dirname(__file__), '..', 'backend', 'app.py')
        with open(app_path, encoding='utf-8') as fh:
            source = fh.read()
        self.assertIn("create_app(os.environ.get('FLASK_ENV', 'dev'))", source)
