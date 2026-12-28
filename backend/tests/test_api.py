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


def test_file_behavior_events_raise_mass_change_signal_and_appear_in_timeline(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "behavior-test.db")
    for index in range(20):
        event = {
            "source_event_id": f"LABPC:{index}",
            "timestamp": "2026-10-23T12:00:00Z",
            "computer": "LABPC",
            "event_type": "changed",
            "path": f"C:/SentinelPS-Lab/sample-{index}.txt",
            "extension": ".txt",
            "size_bytes": 128,
        }
        response = client.post("/api/behavior/events", headers=AUTH, json=event)
        assert response.status_code == 200
    assert response.json()["verdict"] == "HIGH"
    timeline = client.get("/api/incidents", headers=AUTH)
    assert timeline.status_code == 200
    assert any(item["source"] == "file-behavior" for item in timeline.json()["incidents"])


def test_file_behavior_endpoint_requires_auth():
    response = client.post("/api/behavior/events", json={
        "source_event_id": "LABPC:unauth",
        "timestamp": "2026-10-23T12:00:00Z",
        "computer": "LABPC",
        "event_type": "changed",
        "path": "C:/SentinelPS-Lab/a.txt",
        "extension": ".txt",
        "size_bytes": 12,
    })
    assert response.status_code == 401


def test_ml_endpoint_explains_model_missing(monkeypatch):
    monkeypatch.setattr(main, "MODEL_PATH", main.BASE_DIR / "models" / "missing-model-for-test.joblib")
    response = client.post("/api/ml/analyze", headers=AUTH, json={"command": "Get-Service"})
    assert response.status_code == 503



def test_event_timestamp_requires_timezone():
    event = {
        "source_event_id": "TESTPC:bad-time",
        "timestamp": "2026-10-23T12:00:00",
        "computer": "TESTPC",
        "command_text": "Get-Service",
    }
    response = client.post("/api/events", headers=AUTH, json={"events": [event]})
    assert response.status_code == 422


def test_event_timestamp_is_normalized_to_utc(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "timestamp-test.db")
    event = {
        "source_event_id": "TESTPC:offset-time",
        "timestamp": "2026-10-23T15:00:00+03:00",
        "computer": "TESTPC",
        "command_text": "Get-Service",
    }
    response = client.post("/api/events", headers=AUTH, json={"events": [event]})
    assert response.status_code == 200
    listed = client.get("/api/events", headers=AUTH)
    assert listed.status_code == 200
    assert listed.json()["events"][0]["timestamp"] == "2026-10-23T12:00:00+00:00"


def test_ml_endpoint_handles_corrupt_model_artifact(tmp_path, monkeypatch):
    corrupt_model = tmp_path / "corrupt-model.joblib"
    corrupt_model.write_text("not a valid model", encoding="utf-8")
    monkeypatch.setattr(main, "MODEL_PATH", corrupt_model)
    response = client.post("/api/ml/analyze", headers=AUTH, json={"command": "Get-Service"})
    assert response.status_code == 503
    assert "could not be loaded" in response.json()["detail"]
