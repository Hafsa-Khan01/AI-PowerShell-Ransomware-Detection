# SentinelPS — PowerShell Threat Detection Lab

A React + TypeScript dashboard for exploring PowerShell threat-pattern detection. The interface includes a local command evaluator, example commands, risk findings, session telemetry, a reference pipeline architecture, and a rule transparency page.

## Requirements

- Node.js compatible with the versions required by Vite in `package.json`
- npm

## Run locally

Open a terminal in the `SOC-Dashboard` directory:

```bash
npm install
npm run dev
```

Open the local URL printed by Vite.

## Validate

```bash
npm run lint
npm run build
```

## What is implemented

- Responsive SOC-style dashboard UI
- Local, explainable heuristic checks for a small set of PowerShell command patterns
- Sample benign and suspicious test cases
- Risk scores, category explanations, and selected MITRE ATT&CK references
- Session-only telemetry with verdict filters and clear-log action
- Simulated response status, architecture overview, and rule analytics

## Important limitations

This is a **demonstration**, not a production endpoint security product. The evaluator uses hand-written rules and fixed illustrative scores. It does not load a trained machine-learning model, connect to a Python inference API, collect endpoint telemetry, execute submitted commands, terminate processes, or call a real SOAR service. The sample telemetry is illustrative. A low-risk result is not proof that a command is safe.

Before production use, add a separately tested backend/model, validated training and evaluation data, authenticated API access, real event ingestion, secure audit storage, analyst approval controls, and a thoroughly tested response integration. Do not connect automated containment to production endpoints without careful safety review.

## Project layout

- `src/App.tsx` — dashboard UI and local heuristic logic
- `src/App.css` — responsive dashboard styling
- `src/index.css` — global styles
- `src/main.tsx` — React entry point
