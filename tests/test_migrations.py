import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sqlalchemy import create_engine, inspect, text

from modules.database import apply_schema_migrations, alembic_config_for


class AlembicBootTests(unittest.TestCase):
    """Fresh files are stamped; tracked files upgrade to head."""

    def _sqlite_uri(self, path):
        return 'sqlite:///' + path.replace('\\', '/')

    def test_empty_database_is_stamped_at_head(self):
        fd, path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        uri = self._sqlite_uri(path)
        try:
            apply_schema_migrations(uri)
            engine = create_engine(uri)
            try:
                tables = set(inspect(engine).get_table_names())
                self.assertIn('alembic_version', tables)
                with engine.connect() as conn:
                    version = conn.execute(text('SELECT version_num FROM alembic_version')).scalar()
                self.assertEqual(version, '0010_api_rate_buckets')
            finally:
                engine.dispose()
            # Idempotent on a second boot.
            apply_schema_migrations(uri)
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
            for extra in (path + '-wal', path + '-shm'):
                try:
                    os.remove(extra)
                except OSError:
                    pass

    def test_alembic_config_points_at_this_repo(self):
        cfg = alembic_config_for('sqlite:///:memory:')
        script = cfg.get_main_option('script_location')
        self.assertTrue(script.endswith('migrations') or 'migrations' in script.replace('\\', '/'))
