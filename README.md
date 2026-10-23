# SentinelPS — PowerShell Threat Detection Lab

SentinelPS is a defensive learning project for explainable PowerShell risk analysis. The existing React + TypeScript SOC dashboard is being extended with a **local endpoint telemetry MVP**.

## Current capabilities on this branch

- Responsive SOC-style dashboard with command-pattern analysis, explanations, risk scores and selected MITRE ATT&CK references.
- Optional FastAPI backend with bearer-token-protected analysis, event-ingestion, persisted event listing and summary endpoints.
- SQLite event storage with duplicate event-ID protection.
- Read-only Windows PowerShell collector for existing PowerShell Operational Event ID 4104 records.
- Unit tests for the detector and basic API authorization/analysis behavior.
- Explicit UI warning that analyzed commands are never executed and that response is not automatic.

## Quick start: dashboard

Requirements: Node.js and npm.

```powershell
npm install
npm run dev
```

Use the Vite local URL shown in the terminal.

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

For detailed setup, authorization requirements, Event ID 4104 policy considerations and troubleshooting, see [docs/REAL-WORKING-MVP.md](docs/REAL-WORKING-MVP.md).

The collector reads existing logs only. It does not execute suspicious commands, kill processes, quarantine files, or modify the operating system.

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

This is an educational prototype, not a production EDR or complete ransomware prevention system. The detector uses hand-written explainable heuristics; risk scores are not trained-model confidence or calibrated probabilities. Event ID 4104 collection requires PowerShell Script Block Logging and does not observe all endpoint behavior. A low-risk result is not proof of safety.

No automatic containment is implemented. Do not connect unreviewed automated response to real endpoints. Before production use, the project would need broader data collection, a rigorously evaluated model, stronger key management, deployment hardening, event retention/privacy controls, and extensive Windows integration tests.
