[CmdletBinding()]
param([switch]$SkipDependencyInstall)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $root 'backend'
$python = Join-Path $backend '.venv\Scripts\python.exe'
$vite = Join-Path $root 'node_modules\.bin\vite.cmd'
Set-Location -LiteralPath $root

Write-Host ''
Write-Host 'SentinelPS local showcase launcher' -ForegroundColor Magenta
Write-Host 'Dashboard: http://localhost:3000 | API: http://127.0.0.1:8000' -ForegroundColor Cyan
Write-Host 'No cloud hosting, external account, or payment card is required.' -ForegroundColor Gray

if (-not (Get-Command node -ErrorAction SilentlyContinue) -or -not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw 'Node.js and npm are required. Install Node.js, then rerun this launcher.'
}
if (-not (Test-Path -LiteralPath $vite)) {
    if ($SkipDependencyInstall) { throw 'Frontend dependencies are missing. Run npm ci, or rerun without -SkipDependencyInstall.' }
    Write-Host 'Installing frontend dependencies from package-lock.json...' -ForegroundColor Yellow
    npm ci
    if ($LASTEXITCODE -ne 0) { throw 'npm ci failed. Fix the npm error before launching.' }
}
if (-not (Test-Path -LiteralPath $python)) {
    if ($SkipDependencyInstall) { throw 'Backend virtual environment is missing. Create backend\.venv and install backend\requirements.txt, or rerun without -SkipDependencyInstall.' }
    if (-not (Get-Command py -ErrorAction SilentlyContinue)) { throw 'Python Launcher (py) is required to create the backend virtual environment.' }
    Write-Host 'Creating the local backend virtual environment...' -ForegroundColor Yellow
    py -3 -m venv (Join-Path $backend '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create backend virtual environment.' }
}
if (-not $SkipDependencyInstall) {
    Write-Host 'Checking/installing backend requirements...' -ForegroundColor Yellow
    & $python -m pip install -r (Join-Path $backend 'requirements.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Backend dependency installation failed. Review the pip output.' }
}

$token = ([guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N'))
$backendCommand = 'Set-Location -LiteralPath ' + "'" + $backend + "'" + '; $env:SENTINELPS_API_TOKEN=' + "'" + $token + "'" + '; & ' + "'" + $python + "'" + ' -m uvicorn app.main:app --host 127.0.0.1 --port 8000'
$frontendCommand = 'Set-Location -LiteralPath ' + "'" + $root + "'" + '; npm run dev'

Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoExit', '-Command', $backendCommand) -WindowStyle Minimized
Start-Sleep -Seconds 2
Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoExit', '-Command', $frontendCommand) -WindowStyle Minimized
Start-Sleep -Seconds 3
Start-Process 'http://localhost:3000'

Write-Host ''
Write-Host 'Dashboard opened in your browser.' -ForegroundColor Green
Write-Host 'In the dashboard API panel, use this bearer token:' -ForegroundColor Yellow
Write-Host $token -ForegroundColor White
Write-Host 'API URL: http://127.0.0.1:8000' -ForegroundColor Cyan
Write-Host 'Keep the two minimized service windows open during the showcase.' -ForegroundColor Gray
