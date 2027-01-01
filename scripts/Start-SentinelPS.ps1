[CmdletBinding()]
param(
    [switch]$SkipDependencyInstall
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $root 'backend'
$venvPython = Join-Path $backend '.venv\Scripts\python.exe'
$nodeModules = Join-Path $root 'node_modules'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw 'Node.js is required. Install the current Node.js LTS release, then run this launcher again.'
}
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw 'npm is required. Install Node.js with npm, then run this launcher again.'
}
if (-not (Get-Command py -ErrorAction SilentlyContinue) -and -not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw 'Python 3 is required. Install Python and ensure the py launcher or python is on PATH.'
}

if (-not $SkipDependencyInstall) {
    if (-not (Test-Path -LiteralPath $nodeModules)) {
        Write-Host 'Installing frontend dependencies...' -ForegroundColor Cyan
        Push-Location $root
        try { npm ci; if ($LASTEXITCODE -ne 0) { throw 'npm ci failed.' } }
        finally { Pop-Location }
    }

    if (-not (Test-Path -LiteralPath $venvPython)) {
        Write-Host 'Creating the local backend virtual environment...' -ForegroundColor Cyan
        Push-Location $backend
        try {
            if (Get-Command py -ErrorAction SilentlyContinue) { py -3 -m venv .venv }
            else { python -m venv .venv }
            if ($LASTEXITCODE -ne 0) { throw 'Could not create backend virtual environment.' }
        }
        finally { Pop-Location }
    }

    $requirements = Join-Path $backend 'requirements.txt'
    $requirementsHash = (Get-FileHash -LiteralPath $requirements -Algorithm SHA256).Hash
    $dependencyMarker = Join-Path $backend '.venv\.sentinelps-requirements.sha256'
    $installedHash = if (Test-Path -LiteralPath $dependencyMarker) { (Get-Content -LiteralPath $dependencyMarker -Raw).Trim() } else { '' }
    if ($installedHash -ne $requirementsHash) {
        Write-Host 'Installing or updating backend dependencies...' -ForegroundColor Cyan
        & $venvPython -m pip install -r $requirements
        if ($LASTEXITCODE -ne 0) { throw 'Backend dependency installation failed.' }
        Set-Content -LiteralPath $dependencyMarker -Value $requirementsHash -Encoding ASCII
    }
    else {
        Write-Host 'Backend dependencies already prepared; skipping network installation.' -ForegroundColor Green
    }
}

if (-not (Test-Path -LiteralPath $venvPython)) {
    throw 'Backend virtual environment is missing. Run without -SkipDependencyInstall first.'
}
if (-not (Test-Path -LiteralPath $nodeModules)) {
    throw 'Frontend dependencies are missing. Run without -SkipDependencyInstall first.'
}

$token = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$quotedBackend = $backend.Replace("'", "''")
$quotedRoot = $root.Replace("'", "''")
$quotedPython = $venvPython.Replace("'", "''")
$backendCommand = "`$env:SENTINELPS_API_TOKEN='$token'; `$env:PYTHONPATH='$quotedBackend'; Set-Location '$quotedBackend'; & '$quotedPython' -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
$frontendCommand = "Set-Location '$quotedRoot'; npm run dev -- --host 127.0.0.1 --port 5173 --strictPort"

Write-Host ''
Write-Host 'Starting SentinelPS local services...' -ForegroundColor Green
Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoExit', '-Command', $backendCommand)
Start-Sleep -Seconds 2
Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoExit', '-Command', $frontendCommand)

Write-Host ''
Write-Host 'SentinelPS dashboard: http://127.0.0.1:5173' -ForegroundColor Cyan
Write-Host 'Local API health:     http://127.0.0.1:8000/health' -ForegroundColor Cyan
Write-Host ''
Write-Host 'Paste this bearer token into the dashboard API connection panel:' -ForegroundColor Yellow
Write-Host $token -ForegroundColor White
Write-Host ''
Write-Host 'The API listens on loopback only. Collected commands are analyzed as text; they are never executed.'
Write-Host 'To collect existing PowerShell Event ID 4104 records, open another terminal and run:'
Write-Host '$env:SENTINELPS_API_TOKEN = ''<token shown above>'''
Write-Host '.\scripts\Collect-SentinelPS.ps1 -SinceMinutes 15'
Write-Host ''
Write-Host 'For metadata-only file monitoring, select an authorized lab folder:'
Write-Host '.\scripts\Monitor-FileBehavior.ps1 -MonitorPath ''C:\SentinelPS-Lab'''
