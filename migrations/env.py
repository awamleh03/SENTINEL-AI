import os
import sys
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

# Make the project root importable so `backend` and `modules` resolve.
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, BASE_DIR)

from modules.database import db  # noqa: E402
from backend.config import Config  # noqa: E402

config = context.config

if config.config_file_name is not None:
    try:
        fileConfig(config.config_file_name)
    except Exception:
        pass

# Prefer a URL already set on the Alembic config (in-process boot), then
# DATABASE_URL, then the application default. The ini placeholder is ignored.
_PLACEHOLDER = 'driver://user:pass@localhost/dbname'
_configured = config.get_main_option('sqlalchemy.url')
if _configured and _configured != _PLACEHOLDER:
    DB_URL = _configured
else:
    DB_URL = os.environ.get('DATABASE_URL') or Config.SQLALCHEMY_DATABASE_URI
config.set_main_option('sqlalchemy.url', DB_URL.replace('%', '%%'))

# Metadata used for autogenerate / future revisions.
target_metadata = db.metadata


def run_migrations_offline():
    context.configure(
        url=DB_URL,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={'paramstyle': 'named'},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix='sqlalchemy.',
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
