# SentinelPS — PowerShell Threat Detection Lab

SentinelPS is a defensive learning project for explainable PowerShell risk analysis. The existing React + TypeScript SOC dashboard is being extended with a **local endpoint telemetry MVP**.

## Current capabilities on this branch

- Responsive SOC-style dashboard with command-pattern analysis, explanations, risk scores and selected MITRE ATT&CK references.
- Explainable backend rules for recovery inhibition, event-log clearing, Defender tampering, registry Run/RunOnce persistence, scheduled-task creation, remote content retrieval and encoded execution indicators.
- Optional FastAPI backend with bearer-token-protected analysis, event-ingestion, persisted event listing and summary endpoints.
- SQLite event storage with duplicate event-ID protection.
- Read-only Windows PowerShell collector for existing PowerShell Operational Event ID 4104 records, with retry-safe cursor advancement and API-sized batching.
- Metadata-only file-change monitor with a simple mass-change triage heuristic for an explicitly selected lab folder.
- Optional scikit-learn text baseline with a reproducible training/evaluation script and a clearly labeled synthetic dataset.
- Unified incident timeline with JSON evidence export; demo sample rows and Windows event records are labeled separately.
- Regression tests for detector rules, API authorization, timestamp normalization, SQLite transaction lifecycle, unified summaries, incident ordering, file-change burst escalation, and optional ML artifact generation.
- Explicit UI warning that analyzed commands are never executed and that response is not automatic.

## Quick start: local showcase

For the one-browser-tab local showcase on Windows, run this from the repository root in PowerShell:

```powershell
.\scripts\Start-SentinelPS-Showcase.ps1
```

The launcher installs missing local dependencies, starts the FastAPI service and Vite dashboard in separate minimized terminals, opens `http://localhost:3000`, and prints the temporary API bearer token. Keep both service windows open. No cloud hosting or payment card is required.

To start only the dashboard manually:

```powershell
npm ci
npm run dev
```

The Vite development server is pinned to `http://localhost:3000`.

## Quick start: local API

Open a second PowerShell terminal at the repository root:

```powershell
cd backend
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
$env:SENTINELPS_API_TOKEN = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Keep the API terminal open. Visit `http://127.0.0.1:8000/health`. In the dashboard's **Connect real endpoint telemetry** panel, enter `http://127.0.0.1:8000` and the same token, then choose **Connect & load events**.

## Windows event collection

For detailed setup, authorization requirements, Event ID 4104 policy considerations, file metadata monitoring and ML baseline training, see [docs/REAL-WORKING-MVP.md](docs/REAL-WORKING-MVP.md).

The collector reads existing logs only, retries failed batches without advancing its cursor, and detects record-ID resets after an event-log clear or recreation. The file monitor retries transient API failures and warns if the watcher reports missed events. Neither script executes suspicious commands, kills processes, quarantines files, or modifies the operating system.

## Validate

Frontend:

```powershell
npm run lint
npm run build
```

Backend, from the `backend` directory after activating the virtual environment:

```powershell
python -m pytest -q
```

## Honest scope and limitations

This is an educational prototype, not a production EDR or complete ransomware prevention system. Rule scores are explainable heuristics. The optional ML baseline uses a tiny synthetic dataset and is not validated; its confidence is not calibrated. File-change thresholds are triage signals, not proof of ransomware. Event ID 4104 collection requires PowerShell Script Block Logging and does not observe all endpoint behavior. A low-risk result is not proof of safety.

No automatic containment is implemented. Do not connect unreviewed automated response to real endpoints. Before production use, the project would need broader data collection, a rigorously evaluated model, stronger key management, deployment hardening, event retention/privacy controls, and extensive Windows integration tests.
