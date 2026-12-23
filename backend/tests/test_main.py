
import os
import sys
import tempfile
from pathlib import Path

# Use a separate temporary database for testing.
TEST_DB_PATH = Path(tempfile.gettempdir()) / "phishguard_pytest.db"
os.environ["DATABASE_PATH"] = str(TEST_DB_PATH)

# Allow Python to locate backend/main.py.
BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient
import main


def setup_function():
    """Start each test with an empty test database."""
    main.DB_PATH = TEST_DB_PATH
    main.init_db()

    import sqlite3
    with sqlite3.connect(main.DB_PATH) as db:
        db.execute("DELETE FROM scans")
        db.commit()


client = TestClient(main.app)


def test_home_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert response.json()["version"] == "3.0.0"


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["database"] == "available"


def test_analyze_valid_https_url():
    response = client.post(
        "/analyze",
        json={"url": "https://example.com"}
    )

    assert response.status_code == 200

    data = response.json()
    assert data["url"] == "https://example.com"
    assert data["result"] == "No obvious risk signals"
    assert data["risk_score"] == 0
    assert data["assessment_type"] == "Heuristic URL screening"


def test_analyze_adds_https_when_scheme_is_missing():
    response = client.post(
        "/analyze",
        json={"url": "example.com"}
    )

    assert response.status_code == 200
    assert response.json()["url"] == "https://example.com"


def test_analyze_suspicious_url():
    response = client.post(
        "/analyze",
        json={"url": "http://secure-login-example.zip"}
    )

    assert response.status_code == 200
    assert response.json()["result"] == "Suspicious"
    assert response.json()["risk_score"] >= 25


def test_reject_url_with_spaces():
    response = client.post(
        "/analyze",
        json={"url": "https://example .com"}
    )

    assert response.status_code == 400


def test_reject_unsupported_scheme():
    response = client.post(
        "/analyze",
        json={"url": "ftp://example.com"}
    )

    assert response.status_code == 400


def test_reject_url_with_credentials():
    response = client.post(
        "/analyze",
        json={"url": "https://user:password@example.com"}
    )

    assert response.status_code == 400


def test_reject_invalid_port():
    response = client.post(
        "/analyze",
        json={"url": "https://example.com:invalid"}
    )

    assert response.status_code == 400


def test_reject_empty_url():
    response = client.post(
        "/analyze",
        json={"url": ""}
    )

    assert response.status_code == 422


def test_history_contains_analyzed_url():
    client.post(
        "/analyze",
        json={"url": "https://example.com"}
    )

    response = client.get("/history")

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["url"] == "https://example.com"


def test_delete_history():
    client.post(
        "/analyze",
        json={"url": "https://example.com"}
    )

    response = client.delete("/history")

    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert client.get("/history").json() == []

def test_health_database_available():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["database"] == "available"


def test_health_database_unavailable(tmp_path, monkeypatch):
    # Point the health check to a new database without a scans table.
    unavailable_db = tmp_path / "unavailable.db"
    monkeypatch.setattr(main, "DB_PATH", unavailable_db)

    response = client.get("/health")

    assert response.status_code == 503
    assert response.json()["status"] == "unhealthy"
    assert response.json()["database"] == "unavailable"
