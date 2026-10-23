# SentinelPS: real telemetry MVP (Windows)

This branch adds a **local defensive telemetry path** to the existing React dashboard project: a FastAPI service, explainable detection rules, SQLite event storage, API authentication, tests, and a read-only PowerShell event-log collector.

## What becomes real

- The API analyzes submitted text without executing it.
- The collector reads existing Windows PowerShell Operational Event ID 4104 records and sends them only to the local API URL you configure.
- Findings are persisted in SQLite, deduplicated by computer + Windows record ID, and retrievable through authenticated endpoints.
- /health checks whether the service is running; /api/summary and /api/events expose stored telemetry.

## What this is not

This is not a trained AI/ML classifier, an EDR agent, a ransomware file-system behavior detector, or an automatic containment system. It does not terminate processes, quarantine files, delete files, or execute collected commands. Rule scores are explainable heuristics, not calibrated probabilities. Event 4104 collection depends on PowerShell Script Block Logging being enabled and does not capture every possible activity.

## 1. Start the API (Windows PowerShell)

From the repository root:

```powershell
cd backend
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
$env:SENTINELPS_API_TOKEN = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Keep this terminal open. The API deliberately binds to loopback (127.0.0.1) rather than exposing an unauthenticated service to the network. Use a strong random token and do not share it in screenshots or commit it to Git.

Open http://127.0.0.1:8000/health. It should return status: ok. The API's OpenAPI docs are at http://127.0.0.1:8000/docs.

## 2. Enable event collection

On a test Windows machine you control, enable PowerShell Script Block Logging using your organization's approved policy or Windows Group Policy. Group Policy location: **Computer Configuration → Administrative Templates → Windows Components → Windows PowerShell → Turn on PowerShell Script Block Logging**. This setting can log sensitive command/script contents, so enable it only on an authorized test machine and handle logs as sensitive data.

The collector only reads Event ID 4104 from Microsoft-Windows-PowerShell/Operational. Run PowerShell with permission to read that log:

```powershell
$env:SENTINELPS_API_TOKEN = '<paste the same token used by the API>'
.\\scripts\\Collect-SentinelPS.ps1 -SinceMinutes 15
```

For periodic polling:

```powershell
.\\scripts\\Collect-SentinelPS.ps1 -SinceMinutes 15 -Watch -PollSeconds 15
```

The collector may re-read older records; the API deduplicates records by source event ID. Event-log availability, policy and permissions vary by Windows edition and organization. This collector does not create test attacks or execute commands.

## 3. API endpoints

All endpoints except /health require Authorization: Bearer <SENTINELPS_API_TOKEN>.

- POST /api/analyze with JSON {"command":"Get-Service"} — analyze text only.
- POST /api/events with {"events":[...]} — ingest a batch of Windows event records.
- GET /api/events?limit=100 — list recent persisted findings.
- GET /api/summary — aggregate stored verdict counts.

Example read-only API check:

```powershell
$headers = @{ Authorization = "Bearer $env:SENTINELPS_API_TOKEN" }
Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/summary' -Headers $headers
```

## 4. Run tests

From the backend directory with the virtual environment activated:

```powershell
$env:PYTHONPATH = (Get-Location).Path
python -m pytest -q
```

## Integration status

This backend is a separate working service and does not yet replace the React UI's session-only sample telemetry. The current dashboard's response toggle remains a **simulation**. The next integration step is to add an explicit API connection state and render API-sourced events separately from demo fixtures; do not label demo samples as live endpoint telemetry.
