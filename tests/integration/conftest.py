"""
tests/integration/conftest.py
==============================
Integration-test-specific fixtures.
All root conftest fixtures are automatically available here.

If real PostgreSQL / MongoDB are available (CI environment with service
containers), override the 'sqlite_db' and 'mongo_adapter' fixtures here
to swap in the real adapters.

Example (uncomment in CI when real DBs are available):

    import os
    import pytest

    @pytest.fixture(scope="session")
    def sqlite_db():
        '''Override: use real PostgreSQL in CI.'''
        from src.storage.postgres_store import DatabaseAdapter
        pg_config = {
            "host":     os.environ["POSTGRES_HOST"],
            "port":     5432,
            "database": os.environ["POSTGRES_DB"],
            "username": os.environ["POSTGRES_USER"],
            "password": os.environ["POSTGRES_PASSWORD"],
        }
        adapter = DatabaseAdapter(pg_config=pg_config)
        yield adapter
        adapter.close()

    @pytest.fixture(scope="session")
    def mongo_adapter():
        '''Override: use real MongoDB in CI.'''
        from src.storage.mongo_store import MongoAdapter
        adapter = MongoAdapter(mongo_config={
            "uri":      os.environ["MONGO_URI"],
            "database": os.environ.get("MONGO_DB", "forensic_test"),
        })
        yield adapter
        adapter.close()
"""
# Default: use the in-memory fixtures from root conftest (no overrides needed for local dev).
