"""Local-only SentinelPS API. It analyzes text and stores endpoint events; it never executes commands."""
from __future__ import annotations

import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .detector import analyze_command

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = Path(os.getenv("SENTINELPS_DB_PATH", str(BASE_DIR / "data" / "sentinelps.db"))).resolve()
API_TOKEN = os.getenv("SENTINELPS_API_TOKEN", "")

app = FastAPI(title="SentinelPS Local Telemetry API", version="0.2.0", description="Local defensive PowerShell telemetry and explainable detection. Does not execute or block commands.")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:4173", "http://localhost:4173"],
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
    conn.commit()
    return conn


def require_token(authorization: Annotated[str | None, Header()] = None) -> None:
    if not API_TOKEN:
        raise HTTPException(status_code=503, detail="Set SENTINELPS_API_TOKEN before using protected API endpoints")
    expected = f"Bearer {API_TOKEN}"
    if not authorization or not hmac.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="Missing or invalid bearer token")


class AnalyzeRequest(BaseModel):
    command: str = Field(max_length=100_000)


class EndpointEvent(BaseModel):
    source_event_id: str = Field(min_length=1, max_length=300)
    timestamp: str = Field(min_length=1, max_length=100)
    computer: str = Field(min_length=1, max_length=255)
    username: str = Field(default="unknown", max_length=255)
    windows_event_id: int = Field(default=4104, ge=1, le=65535)
    command_text: str = Field(min_length=1, max_length=100_000)


class EventBatch(BaseModel):
    events: list[EndpointEvent] = Field(max_length=500)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "sentinelps-local-api", "version": app.version}


@app.post("/api/analyze")
def analyze(payload: AnalyzeRequest, _: None = Depends(require_token)) -> dict:
    return {"analysis_mode": "explainable_rules", "command_executed": False, "finding": analyze_command(payload.command)}


@app.post("/api/events")
def ingest(payload: EventBatch, _: None = Depends(require_token)) -> dict:
    inserted = 0
    duplicates = 0
    now = datetime.now(timezone.utc).isoformat()
    with connect_db() as conn:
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
    with connect_db() as conn:
        rows = conn.execute("SELECT * FROM endpoint_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    events = []
    for row in rows:
        item = dict(row)
        item["indicators"] = json.loads(item.pop("indicators_json"))
        events.append(item)
    return {"count": len(events), "events": events}


@app.get("/api/summary")
def summary(_: None = Depends(require_token)) -> dict:
    with connect_db() as conn:
        rows = conn.execute("SELECT verdict, COUNT(*) AS count FROM endpoint_events GROUP BY verdict").fetchall()
        total = conn.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0]
    counts = {row["verdict"].lower(): row["count"] for row in rows}
    return {"total": total, "critical": counts.get("critical", 0), "high": counts.get("high", 0), "benign": counts.get("benign", 0)}
