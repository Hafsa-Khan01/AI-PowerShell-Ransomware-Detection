import os

os.environ["SENTINELPS_API_TOKEN"] = "test-token"

from fastapi.testclient import TestClient
from app import main

client = TestClient(main.app)
AUTH = {"Authorization": "Bearer test-token"}


def test_health_is_public():
    assert client.get("/health").json()["status"] == "ok"


def test_analyze_requires_token():
    response = client.post("/api/analyze", json={"command": "Get-Service"})
    assert response.status_code == 401


def test_analyze_never_executes_command():
    response = client.post(
        "/api/analyze",
        headers=AUTH,
        json={"command": "vssadmin.exe delete shadows /all /quiet"},
    )
    assert response.status_code == 200
    assert response.json()["command_executed"] is False
    assert response.json()["finding"]["verdict"] == "CRITICAL"


def test_event_ingestion_is_persisted_and_deduplicated(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "sentinelps-test.db")
    event = {
        "source_event_id": "TESTPC:4104-123",
        "timestamp": "2026-10-23T12:00:00Z",
        "computer": "TESTPC",
        "username": "test-user",
        "windows_event_id": 4104,
        "command_text": "vssadmin.exe delete shadows /all /quiet",
    }
    first = client.post("/api/events", headers=AUTH, json={"events": [event]})
    second = client.post("/api/events", headers=AUTH, json={"events": [event]})
    assert first.status_code == 200
    assert first.json()["inserted"] == 1
    assert second.json()["duplicates"] == 1

    listing = client.get("/api/events", headers=AUTH)
    assert listing.status_code == 200
    assert listing.json()["count"] == 1
    assert listing.json()["events"][0]["verdict"] == "CRITICAL"
