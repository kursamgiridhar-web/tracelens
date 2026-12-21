import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.database import engine, get_db
from backend.main import app


@pytest.fixture
def postgres_api():
    connection = engine.connect()
    outer_transaction = connection.begin()
    test_sessions = sessionmaker(bind=connection, join_transaction_mode="create_savepoint")

    def override_db():
        with test_sessions() as session:
            yield session

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield client, test_sessions
    finally:
        app.dependency_overrides.clear()
        outer_transaction.rollback()
        connection.close()
