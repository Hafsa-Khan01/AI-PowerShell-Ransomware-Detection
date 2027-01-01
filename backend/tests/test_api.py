import os
import sqlite3

import pytest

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


def test_public_demo_analyze_never_executes_or_persists_command():
    response = client.post(
        "/api/demo/analyze",
        json={"command": "vssadmin.exe delete shadows /all /quiet"},
    )
    assert response.status_code == 200
    assert response.json()["command_executed"] is False
    assert response.json()["persisted"] is False
    assert response.json()["analysis_mode"] == "public_demo_rules"
    assert response.json()["finding"]["verdict"] == "CRITICAL"


def test_public_demo_analyze_limits_command_size():
    response = client.post("/api/demo/analyze", json={"command": "x" * 4097})
    assert response.status_code == 422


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
    file_events = client.get("/api/behavior/events?limit=100", headers=AUTH)
    assert file_events.status_code == 200
    assert file_events.json()["count"] == 20
    assert all(item["verdict"] == "HIGH" for item in file_events.json()["events"])
    assert all("Mass-change heuristic" in item["explanation"] for item in file_events.json()["events"])
    timeline = client.get("/api/incidents", headers=AUTH)
    assert timeline.status_code == 200
    assert any(item["source"] == "file-behavior" and item["verdict"] == "HIGH" for item in timeline.json()["incidents"])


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


def test_database_context_closes_connection(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "connection-lifecycle.db")
    with main.database() as connection:
        assert connection.execute("SELECT 1").fetchone()[0] == 1
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")


def test_database_context_rolls_back_failed_transaction(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "rollback-test.db")
    with pytest.raises(RuntimeError):
        with main.database() as connection:
            connection.execute(
                "INSERT INTO endpoint_events "
                "(source_event_id,timestamp,computer,username,windows_event_id,command_text,score,verdict,category,technique,mitre,details,indicators_json,received_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("ROLLBACK:1", "2026-10-23T12:00:00+00:00", "TESTPC", "tester", 4104, "Get-Service", 5, "BENIGN", "LOW", "None", "—", "test", "[]", "2026-10-23T12:00:00+00:00"),
            )
            raise RuntimeError("force rollback")
    with main.database() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM endpoint_events WHERE source_event_id='ROLLBACK:1'"
        ).fetchone()[0]
    assert count == 0


def test_summary_includes_powershell_and_file_behavior_metrics(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "summary-test.db")
    powershell_event = {
        "source_event_id": "SUMMARYPC:4104-1",
        "timestamp": "2026-10-23T12:00:00Z",
        "computer": "SUMMARYPC",
        "command_text": "Get-Service",
    }
    file_event = {
        "source_event_id": "SUMMARYPC:file-1",
        "timestamp": "2026-10-23T12:00:01Z",
        "computer": "SUMMARYPC",
        "event_type": "created",
        "path": "C:/SentinelPS-Lab/sample.txt",
        "extension": ".txt",
        "size_bytes": 32,
    }
    assert client.post("/api/events", headers=AUTH, json={"events": [powershell_event]}).status_code == 200
    assert client.post("/api/behavior/events", headers=AUTH, json=file_event).status_code == 200

    response = client.get("/api/summary", headers=AUTH)
    assert response.status_code == 200
    summary = response.json()
    assert summary["total"] == 1
    assert summary["file_behavior"]["total"] == 1
    assert summary["file_behavior"]["benign"] == 1


def test_incident_timeline_sorts_legacy_timestamp_formats_chronologically(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "legacy-timeline.db")
    with main.database() as connection:
        rows = [
            ("LEGACY:1", "2026-10-23T12:00:00Z", "LEGACYPC", "tester", 4104, "earlier event", 5, "BENIGN", "LOW", "None", "—", "legacy timestamp", "[]", "2026-10-23T12:00:00+00:00"),
            ("LEGACY:2", "2026-10-23T12:30:00+00:00", "LEGACYPC", "tester", 4104, "later event", 5, "BENIGN", "LOW", "None", "—", "normalized timestamp", "[]", "2026-10-23T12:30:00+00:00"),
        ]
        connection.executemany(
            "INSERT INTO endpoint_events "
            "(source_event_id,timestamp,computer,username,windows_event_id,command_text,score,verdict,category,technique,mitre,details,indicators_json,received_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )

    response = client.get("/api/incidents", headers=AUTH)
    assert response.status_code == 200
    evidence = [item["evidence"] for item in response.json()["incidents"]]
    assert evidence == ["later event", "earlier event"]


def test_suspicious_extension_burst_is_critical_and_groups_the_window(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "suspicious-extension-burst.db")
    for index in range(8):
        event = {
            "source_event_id": f"CRYPTPC:{index}",
            "timestamp": f"2026-10-23T12:00:{index:02d}Z",
            "computer": "CRYPTPC",
            "event_type": "changed",
            "path": f"C:/SentinelPS-Lab/sample-{index}.locked",
            "extension": ".locked",
            "size_bytes": 128,
        }
        response = client.post("/api/behavior/events", headers=AUTH, json=event)
        assert response.status_code == 200

    assert response.json()["verdict"] == "CRITICAL"
    listing = client.get("/api/behavior/events?limit=100", headers=AUTH)
    assert listing.status_code == 200
    assert listing.json()["count"] == 8
    assert all(item["verdict"] == "CRITICAL" for item in listing.json()["events"])


def test_database_backup_requires_auth():
    response = client.get("/api/backup")
    assert response.status_code == 401


def test_database_backup_downloads_consistent_sqlite_snapshot(tmp_path, monkeypatch):
    database_path = tmp_path / "backup-source.db"
    monkeypatch.setattr(main, "DB_PATH", database_path)
    event = {
        "source_event_id": "BACKUPPC:4104-1",
        "timestamp": "2026-10-23T12:00:00Z",
        "computer": "BACKUPPC",
        "command_text": "Get-Service",
    }
    inserted = client.post("/api/events", headers=AUTH, json={"events": [event]})
    assert inserted.status_code == 200

    response = client.get("/api/backup", headers=AUTH)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/vnd.sqlite3")
    backup_path = tmp_path / "downloaded-backup.sqlite3"
    backup_path.write_bytes(response.content)
    with sqlite3.connect(backup_path) as backup:
        count = backup.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0]
    assert count == 1
