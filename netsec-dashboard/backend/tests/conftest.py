import os
import tempfile
from pathlib import Path

_root = Path(tempfile.mkdtemp(prefix="meridian-test-"))
os.environ["DATA_DIR"] = str(_root)
os.environ["DATABASE_URL"] = "sqlite:///" + (_root / "test.db").as_posix()
os.environ["SEED_DEMO"] = "false"
os.environ["ADMIN_USERNAME"] = "admin"
os.environ["ADMIN_PASSWORD"] = "test-password-value"
os.environ["COOKIE_SECURE"] = "false"
os.environ["DEMO_MODE"] = "true"
os.environ["GVM_HOST"] = ""
os.environ["GVM_PASSWORD"] = ""
os.environ["NESSUS_URL"] = ""
os.environ["NESSUS_ACCESS_KEY"] = ""
os.environ["NESSUS_SECRET_KEY"] = ""
os.environ["NVD_API_KEY"] = ""

import pytest
from fastapi.testclient import TestClient

from app.db import reset_database
from app.main import create_app
from app.security import reset_rate_limit


@pytest.fixture()
def client():
    reset_rate_limit()
    reset_database()
    application = create_app()
    with TestClient(application) as test_client:
        yield test_client


def login(client: TestClient) -> None:
    response = client.post("/api/auth/login", json={"username": "admin", "password": "test-password-value"})
    assert response.status_code == 200, response.text
