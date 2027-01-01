[CmdletBinding()]
param(
    [string]$ApiBase = 'https://sentinelps-production.up.railway.app',
    [int]$SinceMinutes = 15,
    [switch]$Watch,
    [int]$PollSeconds = 15
)

$ErrorActionPreference = 'Stop'
$token = $env:SENTINELPS_API_TOKEN
if ([string]::IsNullOrWhiteSpace($token)) {
    throw 'Set the SENTINELPS_API_TOKEN environment variable before running the collector.'
}
if ($SinceMinutes -lt 1 -or $SinceMinutes -gt 1440) { throw 'SinceMinutes must be between 1 and 1440.' }
if ($PollSeconds -lt 5 -or $PollSeconds -gt 300) { throw 'PollSeconds must be between 5 and 300.' }

$headers = @{ Authorization = "Bearer $token" }
$logName = 'Microsoft-Windows-PowerShell/Operational'
$computer = $env:COMPUTERNAME
$lastRecordId = 0
$lastSuccessfulRecordTime = $null

Write-Host 'SentinelPS read-only PowerShell telemetry collector' -ForegroundColor Cyan
Write-Host "Source: $logName (Event ID 4104); API: $ApiBase"
Write-Host 'Reads existing event logs only. It does not execute, stop, or modify processes.' -ForegroundColor Yellow
Write-Host 'Use only on a Windows machine you own or are authorized to monitor. Event text may contain sensitive data.' -ForegroundColor Yellow

while ($true) {
    $startTime = if ($lastSuccessfulRecordTime) { $lastSuccessfulRecordTime.AddSeconds(-1) } else { (Get-Date).AddMinutes(-$SinceMinutes) }
    $events = @()
    $records = @()
    try {
        $recentRecords = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = 4104; StartTime = $startTime } -ErrorAction Stop |
            Sort-Object RecordId)
        if (
            $recentRecords.Count -gt 0 -and
            $null -ne $lastSuccessfulRecordTime -and
            [long]$recentRecords[-1].RecordId -le $lastRecordId -and
            $recentRecords[-1].TimeCreated -gt $lastSuccessfulRecordTime
        ) {
            Write-Warning 'The PowerShell Operational log record ID/time moved backwards or restarted. Resetting the in-memory cursor after a log clear or recreation.'
            $lastRecordId = 0
        }
        $records = @($recentRecords | Where-Object { $_.RecordId -gt $lastRecordId })
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            $records = @()
        } else {
            throw "Cannot read $logName. Enable PowerShell Script Block Logging and run with permission to read the log. Details: $($_.Exception.Message)"
        }
    }

    foreach ($record in $records) {
        $commandText = [string]$record.Message
        if ([string]::IsNullOrWhiteSpace($commandText)) { $commandText = '[empty Event ID 4104 message]' }
        if ($commandText.Length -gt 100000) {
            $commandText = $commandText.Substring(0, 99980) + '... [TRUNCATED]'
        }
        $events += @{
            source_event_id = "${computer}:$($record.RecordId):$($record.TimeCreated.ToUniversalTime().Ticks)"
            timestamp = $record.TimeCreated.ToUniversalTime().ToString('o')
            computer = $computer
            username = if ($record.UserId) { [string]$record.UserId } else { 'unknown' }
            windows_event_id = [int]$record.Id
            command_text = $commandText
        }
    }

    if ($events.Count -gt 0) {
        $batchSize = 100
        $ingestSucceeded = $true
        $totalInserted = 0
        $totalDuplicates = 0

        for ($offset = 0; $offset -lt $events.Count; $offset += $batchSize) {
            $lastIndex = [Math]::Min($offset + $batchSize - 1, $events.Count - 1)
            $batch = @($events[$offset..$lastIndex])
            $body = @{ events = $batch } | ConvertTo-Json -Depth 6
            try {
                $response = Invoke-RestMethod -Method Post -Uri "$ApiBase/api/events" -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 15
                $totalInserted += [int]$response.inserted
                $totalDuplicates += [int]$response.duplicates
            } catch {
                $ingestSucceeded = $false
                Write-Warning "API ingest failed. The cursor was not advanced; rerun the collector or keep -Watch enabled to retry. $($_.Exception.Message)"
                break
            }
        }

        if ($ingestSucceeded) {
            $lastRecordId = [long]$records[-1].RecordId
            $lastSuccessfulRecordTime = $records[-1].TimeCreated
            Write-Host "[$(Get-Date -Format T)] Sent $($events.Count); new $totalInserted; duplicates $totalDuplicates" -ForegroundColor Green
        }
    } else {
        Write-Host "[$(Get-Date -Format T)] No new Event ID 4104 records found."
    }

    if (-not $Watch) { break }
    Start-Sleep -Seconds $PollSeconds
}
