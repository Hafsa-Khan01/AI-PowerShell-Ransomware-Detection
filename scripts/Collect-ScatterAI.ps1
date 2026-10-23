[CmdletBinding()]
param(
    [string]$ApiBase = 'http://127.0.0.1:8000',
    [int]$SinceMinutes = 15,
    [switch]$Watch,
    [int]$PollSeconds = 15
)

$ErrorActionPreference = 'Stop'
$token = $env:SCATTERAI_API_TOKEN
if ([string]::IsNullOrWhiteSpace($token)) { $token = $env:SENTINELPS_API_TOKEN }
if ([string]::IsNullOrWhiteSpace($token)) {
    throw 'Set SCATTERAI_API_TOKEN before running the collector (legacy SENTINELPS_API_TOKEN is also accepted).'
}
if ($SinceMinutes -lt 1 -or $SinceMinutes -gt 1440) { throw 'SinceMinutes must be between 1 and 1440.' }
if ($PollSeconds -lt 5 -or $PollSeconds -gt 300) { throw 'PollSeconds must be between 5 and 300.' }

$headers = @{ Authorization = "Bearer $token" }
$logName = 'Microsoft-Windows-PowerShell/Operational'
$computer = $env:COMPUTERNAME
$lastRecordId = 0

Write-Host 'SCATTER AI read-only PowerShell telemetry collector' -ForegroundColor Cyan
Write-Host "Source: $logName (Event ID 4104); API: $ApiBase"
Write-Host 'Reads existing event logs only. It does not execute, stop, or modify processes.' -ForegroundColor Yellow

while ($true) {
    $startTime = (Get-Date).AddMinutes(-$SinceMinutes)
    $events = @()
    try {
        $records = Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = 4104; StartTime = $startTime } -ErrorAction SilentlyContinue |
            Where-Object { $_.RecordId -gt $lastRecordId } |
            Sort-Object RecordId
    } catch {
        throw "Cannot read $logName. Enable PowerShell Script Block Logging and run with permission to read the log. Details: $($_.Exception.Message)"
    }

    foreach ($record in $records) {
        if ($record.RecordId -gt $lastRecordId) { $lastRecordId = $record.RecordId }
        $events += @{
            source_event_id = "$computer:$($record.RecordId)"
            timestamp = $record.TimeCreated.ToUniversalTime().ToString('o')
            computer = $computer
            username = if ($record.UserId) { [string]$record.UserId } else { 'unknown' }
            windows_event_id = [int]$record.Id
            command_text = [string]$record.Message
        }
    }

    if ($events.Count -gt 0) {
        $body = @{ events = $events } | ConvertTo-Json -Depth 6
        try {
            $response = Invoke-RestMethod -Method Post -Uri "$ApiBase/api/events" -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 15
            Write-Host "[$(Get-Date -Format T)] Sent $($response.received); new $($response.inserted); duplicates $($response.duplicates)" -ForegroundColor Green
        } catch {
            Write-Warning "API ingest failed. Keep the API running and check the token. $($_.Exception.Message)"
        }
    } else {
        Write-Host "[$(Get-Date -Format T)] No new Event ID 4104 records found."
    }

    if (-not $Watch) { break }
    Start-Sleep -Seconds $PollSeconds
}
