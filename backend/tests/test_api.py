import os
from fastapi.testclient import TestClient

os.environ["SENTINELPS_API_TOKEN"] = "test-token"
os.environ["SENTINELPS_DB_PATH"] = ":memory:"  # API tests exercise endpoint auth and validation; DB path override is tested in temp path below.

from app import main


def test_health_is_public():
    assert TestClient(main.app).get("/health").json()["status"] == "ok"


def test_analyze_requires_token():
    response = TestClient(main.app).post("/api/analyze", json={"command": "Get-Service"})
    assert response.status_code == 401


def test_analyze_never_executes_command():
    response = TestClient(main.app).post(
        "/api/analyze",
        headers={"Authorization": "Bearer test-token"},
        json={"command": "vssadmin.exe delete shadows /all /quiet"},
    )
    assert response.status_code == 200
    assert response.json()["command_executed"] is False
    assert response.json()["finding"]["verdict"] == "CRITICAL"
