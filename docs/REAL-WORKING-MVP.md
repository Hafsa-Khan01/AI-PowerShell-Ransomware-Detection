# SentinelPS: local endpoint telemetry and behavior MVP

This feature branch adds a defensive local telemetry path to the existing React dashboard: FastAPI, SQLite, PowerShell Script Block Logging collection, metadata-only file-change monitoring, a unified incident timeline, JSON report export, and an optional educational ML baseline.

## Honest feature status

- PowerShell telemetry reads existing Event ID 4104 records when the authorized test system has Script Block Logging enabled.
- File behavior telemetry observes file metadata under a folder you explicitly choose. It does not read file contents, encrypt/decrypt files, delete files, or stop processes.
- Mass-change detection uses a simple threshold: 20 file events in 60 seconds or 8 events with selected suspicious extensions (`.locked`, `.encrypted`, `.crypt`, `.crypto`, `.ryk`, `.enc`). When the threshold is reached, the API promotes all events from that computer in the 60-second window to the same incident severity so the timeline shows the full burst. This is a triage signal, not proof of ransomware.
- Ingestion timestamps must be ISO-8601 values with an explicit timezone; the API normalizes them to UTC before persistence so the incident timeline sorts consistently.
- ML baseline trains a character n-gram TF-IDF + logistic regression model on a small synthetic dataset. It is an educational pipeline demonstration, not a validated ransomware classifier.
- Investigation provides a combined timeline and JSON evidence export.
- Response is alert and analyst review only. No automatic process termination or quarantine is implemented.

## 1. Start the API (Windows PowerShell)

From the repository root:

~~~powershell
cd backend
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
$env:SENTINELPS_API_TOKEN = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

Keep this terminal open. The API binds to loopback only. Open http://127.0.0.1:8000/health. Protected endpoints require the same token in Authorization: Bearer token.

## 2. Start the dashboard

Open a second terminal at the repository root:

~~~powershell
npm ci
npm run dev
~~~

Open the Vite URL printed by the terminal. In the Connect real endpoint telemetry panel, enter http://127.0.0.1:8000 and the token from the API terminal, then choose Connect & load events. The dashboard distinguishes sample fixtures from Windows Event Log data. In the Command Evaluator, use **Analyze locally** for the browser rules or **Analyze with API** to send the command text to the protected FastAPI `/api/analyze` endpoint; the backend analyzes text only and never executes it. The Incident Timeline tab combines PowerShell records and file metadata events received by the API.

## 3. Collect PowerShell events

Enable PowerShell Script Block Logging only on an authorized test machine and in accordance with your organization's policy. Group Policy path: Computer Configuration → Administrative Templates → Windows Components → Windows PowerShell → Turn on PowerShell Script Block Logging. This can record sensitive script content; protect the resulting logs.

~~~powershell
$env:SENTINELPS_API_TOKEN = '<same token as the API>'
.\\scripts\\Collect-SentinelPS.ps1 -SinceMinutes 15
~~~

To poll periodically, add -Watch -PollSeconds 15. The collector only reads existing Event ID 4104 records from Microsoft-Windows-PowerShell/Operational; it does not create attack activity. It truncates unusually large script-block messages to the API's 100,000-character field limit and submits at most 100 records per API request. If any batch fails, the collector does not advance its record cursor; with `-Watch` enabled it retries those records on the next poll, otherwise rerun the collector. Already accepted records are safely deduplicated by the API. Event IDs include the computer, Windows record ID and event timestamp; the in-memory cursor detects record-ID resets after a log clear or recreation.

## 4. Monitor file-change metadata in a lab folder

Create a dedicated empty test folder you own, for example C:\\SentinelPS-Lab. Start the API and set the same token in a new PowerShell terminal:

~~~powershell
$env:SENTINELPS_API_TOKEN = '<same token as the API>'
.\\scripts\\Monitor-FileBehavior.ps1 -MonitorPath 'C:\\SentinelPS-Lab'
~~~

This watches metadata under the selected folder recursively. Use only a lab folder with non-sensitive files. It reports path, extension, size and event type, not file contents. Transient API submission failures are retried up to three times; watcher errors are surfaced because buffer overflow can mean events were missed and a manual rescan is required. Stop with Ctrl+C. The heuristic may generate false positives or miss real attacks; do not use it as a replacement for endpoint security software.

## 5. Train and evaluate the educational ML baseline

From the backend directory with the virtual environment active:

~~~powershell
python -m ml.train_model
~~~

The script creates models/powershell_baseline.joblib and models/evaluation_report.json. The Analytics tab then offers optional ML analysis. Metrics on the small synthetic dataset are illustrative only. Before any real-world claim, use a representative labeled dataset, host/time-separated evaluation, false-positive analysis, calibration, and independent validation. Do not call the score calibrated confidence.

## 6. API endpoints

All except /health require a bearer token.

- POST /api/analyze — explainable heuristic analysis of text only.
- POST /api/ml/analyze — optional model inference after training.
- POST /api/events — ingest Windows PowerShell events.
- GET /api/events?limit=100 — persisted PowerShell events.
- POST /api/behavior/events — ingest file metadata event.
- GET /api/behavior/events?limit=100 — file metadata events.
- GET /api/incidents?limit=100 — unified investigation timeline.
- GET /api/summary — PowerShell and file-behavior event totals by severity.

## 7. Validation

Frontend:

~~~powershell
npm run lint
npm run build
~~~

Backend, run from the backend directory after installing requirements:

~~~powershell
$env:PYTHONPATH = (Get-Location).Path
python -m pytest -q
~~~

## Safety and limitations

This is an educational prototype, not a production EDR or complete ransomware prevention system. It does not execute collected commands or perform automatic containment. Detection is based on simple heuristics and a tiny synthetic ML dataset; false positives and false negatives are expected. Event collection depends on Windows logging configuration, permissions and available event sources. Avoid sending sensitive logs to systems you do not control, and never expose the local API to a public network without a separate security review.
