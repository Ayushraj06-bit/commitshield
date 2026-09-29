from alembic import context
from sqlalchemy import create_engine

from app.models import Base

# Tests pass their own URL via config.attributes; otherwise use app settings.
url = context.config.attributes.get("url")
if url is None:
    from app.config import settings

    url = settings.database_url

with create_engine(url).connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
