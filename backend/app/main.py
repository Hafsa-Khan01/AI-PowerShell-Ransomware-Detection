"""Local-only SentinelPS API. It analyzes text and stores endpoint events; it never executes commands."""
from __future__ import annotations

import hmac
import json
import os
import sqlite3
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.background import BackgroundTask
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from .detector import analyze_command

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = Path(os.getenv("SENTINELPS_DB_PATH", str(BASE_DIR / "data" / "sentinelps.db"))).resolve()
API_TOKEN = os.getenv("SENTINELPS_API_TOKEN", "")
MODEL_PATH = BASE_DIR / "models" / "powershell_baseline.joblib"

app = FastAPI(title="SentinelPS Local Telemetry API", version="0.2.0", description="Local defensive PowerShell telemetry and explainable detection. Does not execute or block commands.")
DEFAULT_ALLOWED_ORIGINS = [
    "https://hafsa-khan01.github.io",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:4173",
    "http://localhost:4173",
]
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("SENTINELPS_ALLOWED_ORIGINS", ",".join(DEFAULT_ALLOWED_ORIGINS)).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


def connect_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS endpoint_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_event_id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        computer TEXT NOT NULL,
        username TEXT NOT NULL,
        windows_event_id INTEGER NOT NULL,
        command_text TEXT NOT NULL,
        score INTEGER NOT NULL,
        verdict TEXT NOT NULL,
        category TEXT NOT NULL,
        technique TEXT NOT NULL,
        mitre TEXT NOT NULL,
        details TEXT NOT NULL,
        indicators_json TEXT NOT NULL,
        received_at TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS behavior_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_event_id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        computer TEXT NOT NULL,
        event_type TEXT NOT NULL,
        path TEXT NOT NULL,
        extension TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        score INTEGER NOT NULL,
        verdict TEXT NOT NULL,
        explanation TEXT NOT NULL,
        received_at TEXT NOT NULL
    )""")
    conn.commit()
    return conn


@contextmanager
def database():
    """Yield a SQLite connection and always close it after the request."""
    conn = connect_db()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def require_token(authorization: Annotated[str | None, Header()] = None) -> None:
    if not API_TOKEN:
        raise HTTPException(status_code=503, detail="Set SENTINELPS_API_TOKEN before using protected API endpoints")
    expected = f"Bearer {API_TOKEN}"
    if not authorization or not hmac.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="Missing or invalid bearer token")


class AnalyzeRequest(BaseModel):
    command: str = Field(max_length=100_000)


class DemoAnalyzeRequest(BaseModel):
    command: str = Field(min_length=1, max_length=4_096)


class TimestampedEvent(BaseModel):
    timestamp: str = Field(min_length=1, max_length=100)

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp(cls, value: str) -> str:
        """Require an explicit timezone and store event times as UTC ISO-8601."""
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("timestamp must be a valid ISO-8601 datetime") from exc
        if parsed.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        return parsed.astimezone(timezone.utc).isoformat()


class EndpointEvent(TimestampedEvent):
    source_event_id: str = Field(min_length=1, max_length=300)
    computer: str = Field(min_length=1, max_length=255)
    username: str = Field(default="unknown", max_length=255)
    windows_event_id: int = Field(default=4104, ge=1, le=65535)
    command_text: str = Field(min_length=1, max_length=100_000)


class EventBatch(BaseModel):
    events: list[EndpointEvent] = Field(max_length=500)


class FileBehaviorEvent(TimestampedEvent):
    source_event_id: str = Field(min_length=1, max_length=300)
    computer: str = Field(min_length=1, max_length=255)
    event_type: str = Field(pattern="^(created|changed|deleted|renamed)$")
    path: str = Field(min_length=1, max_length=2048)
    extension: str = Field(default="", max_length=30)
    size_bytes: int = Field(default=0, ge=0)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "sentinelps-local-api", "version": app.version}


@app.post("/api/analyze")
def analyze(payload: AnalyzeRequest, _: None = Depends(require_token)) -> dict:
    return {"analysis_mode": "explainable_rules", "command_executed": False, "finding": analyze_command(payload.command)}


@app.post("/api/demo/analyze")
def demo_analyze(payload: DemoAnalyzeRequest) -> dict:
    """Public, read-only demo analysis. It never executes or stores submitted text."""
    return {
        "analysis_mode": "public_demo_rules",
        "command_executed": False,
        "persisted": False,
        "finding": analyze_command(payload.command),
    }


@app.post("/api/ml/analyze")
def ml_analyze(payload: AnalyzeRequest, _: None = Depends(require_token)) -> dict:
    if not MODEL_PATH.exists():
        raise HTTPException(status_code=503, detail="ML model not trained yet. Follow backend/ml/README.md.")
    try:
        import joblib
        model = joblib.load(MODEL_PATH)
        prediction = str(model.predict([payload.command])[0])
        confidence = None
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba([payload.command])[0]
            confidence = round(float(max(probabilities)), 4)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="The local ML artifact could not be loaded. Retrain it with python -m ml.train_model.",
        ) from exc
    return {
        "analysis_mode": "synthetic_dataset_baseline",
        "prediction": prediction,
        "model_confidence": confidence,
        "confidence_is_calibrated": False,
        "command_executed": False,
        "warning": "Educational baseline trained on a small synthetic dataset; not validated for production use.",
    }


@app.post("/api/events")
def ingest(payload: EventBatch, _: None = Depends(require_token)) -> dict:
    inserted = 0
    duplicates = 0
    now = datetime.now(timezone.utc).isoformat()
    with database() as conn:
        for event in payload.events:
            finding = analyze_command(event.command_text)
            cursor = conn.execute(
                """INSERT OR IGNORE INTO endpoint_events
                (source_event_id,timestamp,computer,username,windows_event_id,command_text,score,verdict,category,technique,mitre,details,indicators_json,received_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (event.source_event_id, event.timestamp, event.computer, event.username, event.windows_event_id,
                 event.command_text, finding["score"], finding["verdict"], finding["category"], finding["technique"],
                 finding["mitre"], finding["details"], json.dumps(finding["indicators"]), now),
            )
            inserted += cursor.rowcount
            duplicates += 1 - cursor.rowcount
    return {"received": len(payload.events), "inserted": inserted, "duplicates": duplicates, "command_executed": False}


@app.get("/api/events")
def list_events(limit: Annotated[int, Query(ge=1, le=500)] = 100, _: None = Depends(require_token)) -> dict:
    with database() as conn:
        rows = conn.execute("SELECT * FROM endpoint_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    events = []
    for row in rows:
        item = dict(row)
        item["indicators"] = json.loads(item.pop("indicators_json"))
        events.append(item)
    return {"count": len(events), "events": events}


@app.post("/api/behavior/events")
def ingest_file_behavior(payload: FileBehaviorEvent, _: None = Depends(require_token)) -> dict:
    now = datetime.now(timezone.utc)
    received_at = now.isoformat()
    extension = payload.extension.lower()
    score, verdict = 25, "BENIGN"
    explanation = "Single file-system metadata event; retained for timeline context."
    with database() as conn:
        cursor = conn.execute(
            """INSERT OR IGNORE INTO behavior_events
            (source_event_id,timestamp,computer,event_type,path,extension,size_bytes,score,verdict,explanation,received_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (payload.source_event_id, payload.timestamp, payload.computer, payload.event_type, payload.path,
             extension, payload.size_bytes, score, verdict, explanation, received_at),
        )
        if cursor.rowcount == 0:
            return {"inserted": False, "duplicate": True, "command_executed": False}
        cutoff = (now - timedelta(seconds=60)).isoformat()
        recent = conn.execute(
            "SELECT COUNT(*) AS total, SUM(CASE WHEN lower(extension) IN ('.locked','.encrypted','.crypt','.crypto','.ryk','.enc') THEN 1 ELSE 0 END) AS risky FROM behavior_events WHERE computer=? AND received_at >= ?",
            (payload.computer, cutoff),
        ).fetchone()
        total = int(recent["total"] or 0)
        risky = int(recent["risky"] or 0)
        if total >= 20 or risky >= 8:
            score = 92 if risky >= 8 else 85
            verdict = "CRITICAL" if risky >= 8 else "HIGH"
            explanation = f"Mass-change heuristic: {total} file events in 60 seconds; {risky} with a suspicious extension. Investigate; this is not proof of ransomware."
            conn.execute(
                "UPDATE behavior_events SET score=?, verdict=?, explanation=? WHERE computer=? AND received_at >= ?",
                (score, verdict, explanation, payload.computer, cutoff),
            )
    return {"inserted": True, "duplicate": False, "score": score, "verdict": verdict, "explanation": explanation, "window_events": total, "suspicious_extensions": risky, "command_executed": False}


@app.get("/api/behavior/events")
def list_file_behavior(limit: Annotated[int, Query(ge=1, le=500)] = 100, _: None = Depends(require_token)) -> dict:
    with database() as conn:
        rows = conn.execute("SELECT * FROM behavior_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return {"count": len(rows), "events": [dict(row) for row in rows]}


@app.get("/api/incidents")
def incident_timeline(limit: Annotated[int, Query(ge=1, le=500)] = 100, _: None = Depends(require_token)) -> dict:
    with database() as conn:
        powershell = conn.execute("SELECT id, timestamp, computer, 'powershell' AS source, verdict, score, details AS explanation, command_text AS evidence FROM endpoint_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        files = conn.execute("SELECT id, timestamp, computer, 'file-behavior' AS source, verdict, score, explanation, path AS evidence FROM behavior_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    items = [dict(row) for row in list(powershell) + list(files)]

    def timestamp_key(item: dict) -> datetime:
        raw_timestamp = str(item.get("timestamp", ""))
        try:
            parsed = datetime.fromisoformat(raw_timestamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            return datetime.min.replace(tzinfo=timezone.utc)

    items.sort(key=timestamp_key, reverse=True)
    return {"count": min(len(items), limit), "incidents": items[:limit]}


@app.get("/api/summary")
def summary(_: None = Depends(require_token)) -> dict:
    with database() as conn:
        rows = conn.execute("SELECT verdict, COUNT(*) AS count FROM endpoint_events GROUP BY verdict").fetchall()
        total = conn.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0]
        behavior_rows = conn.execute("SELECT verdict, COUNT(*) AS count FROM behavior_events GROUP BY verdict").fetchall()
        behavior_total = conn.execute("SELECT COUNT(*) FROM behavior_events").fetchone()[0]
    counts = {row["verdict"].lower(): row["count"] for row in rows}
    behavior_counts = {row["verdict"].lower(): row["count"] for row in behavior_rows}
    return {
        "total": total,
        "critical": counts.get("critical", 0),
        "high": counts.get("high", 0),
        "benign": counts.get("benign", 0),
        "file_behavior": {
            "total": behavior_total,
            "critical": behavior_counts.get("critical", 0),
            "high": behavior_counts.get("high", 0),
            "benign": behavior_counts.get("benign", 0),
        },
    }


@app.get("/api/backup")
def download_database_backup(_: None = Depends(require_token)) -> FileResponse:
    """Download a consistent SQLite snapshot; protected because it contains endpoint telemetry."""
    file_descriptor, backup_path = tempfile.mkstemp(prefix="sentinelps-backup-", suffix=".sqlite3")
    os.close(file_descriptor)
    source = None
    destination = None
    try:
        source = connect_db()
        destination = sqlite3.connect(backup_path)
        source.backup(destination)
        destination.close()
        destination = None
        source.close()
        source = None
    except Exception:
        if destination is not None:
            destination.close()
        if source is not None:
            source.close()
        if os.path.exists(backup_path):
            os.unlink(backup_path)
        raise

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-UTC")
    return FileResponse(
        backup_path,
        media_type="application/vnd.sqlite3",
        filename=f"sentinelps-backup-{stamp}.sqlite3",
        background=BackgroundTask(os.unlink, backup_path),
    )
