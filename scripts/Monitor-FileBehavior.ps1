[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$MonitorPath,
    [string]$ApiBase = 'https://sentinelps-production.up.railway.app'
)

$ErrorActionPreference = 'Stop'
$token = $env:SENTINELPS_API_TOKEN
if ([string]::IsNullOrWhiteSpace($token)) { throw 'Set SENTINELPS_API_TOKEN to the same token as the local API.' }
if (-not (Test-Path -LiteralPath $MonitorPath -PathType Container)) { throw 'MonitorPath must be an existing directory you are authorized to monitor.' }

$root = (Resolve-Path -LiteralPath $MonitorPath).Path
$headers = @{ Authorization = "Bearer $token" }
$watcher = [System.IO.FileSystemWatcher]::new($root)
$watcher.IncludeSubdirectories = $true
$watcher.NotifyFilter = [System.IO.NotifyFilters]'FileName, DirectoryName, LastWrite, Size'
$watcher.InternalBufferSize = 16384

$sendEvent = {
    param([string]$EventType, [string]$FullPath)
    try {
        $submitted = $false
        $extension = [System.IO.Path]::GetExtension($FullPath)
        $size = 0
        if (Test-Path -LiteralPath $FullPath -PathType Leaf) {
            try { $size = (Get-Item -LiteralPath $FullPath -ErrorAction Stop).Length } catch { $size = 0 }
        }
        $payload = @{
            source_event_id = "${env:COMPUTERNAME}:$([guid]::NewGuid().ToString('N'))"
            timestamp = [DateTime]::UtcNow.ToString('o')
            computer = $env:COMPUTERNAME
            event_type = $EventType
            path = $FullPath
            extension = $extension
            size_bytes = [long]$size
        } | ConvertTo-Json -Depth 4
        $attempt = 0
        do {
            try {
                $response = Invoke-RestMethod -Method Post -Uri "$ApiBase/api/behavior/events" -Headers $headers -ContentType 'application/json' -Body $payload -TimeoutSec 5
                $submitted = $true
            } catch {
                $attempt++
                if ($attempt -ge 3) { throw }
                Start-Sleep -Seconds ([Math]::Pow(2, $attempt - 1))
            }
        } while (-not $submitted)
        if ($response.verdict -and $response.verdict -ne 'BENIGN') {
            Write-Warning "$($response.verdict) file-change pattern: $($response.explanation)"
        } else {
            Write-Host "[$EventType] $FullPath" -ForegroundColor DarkGray
        }
    } catch {
        Write-Warning "Could not submit file metadata event. $($_.Exception.Message)"
    }
}.GetNewClosure()

$created = Register-ObjectEvent -InputObject $watcher -EventName Created -MessageData $sendEvent -Action {
    & $Event.MessageData 'created' $Event.SourceEventArgs.FullPath
}
$changed = Register-ObjectEvent -InputObject $watcher -EventName Changed -MessageData $sendEvent -Action {
    & $Event.MessageData 'changed' $Event.SourceEventArgs.FullPath
}
$deleted = Register-ObjectEvent -InputObject $watcher -EventName Deleted -MessageData $sendEvent -Action {
    & $Event.MessageData 'deleted' $Event.SourceEventArgs.FullPath
}
$renamed = Register-ObjectEvent -InputObject $watcher -EventName Renamed -MessageData $sendEvent -Action {
    & $Event.MessageData 'renamed' $Event.SourceEventArgs.FullPath
}
$watcherError = Register-ObjectEvent -InputObject $watcher -EventName Error -Action {
    $exception = $Event.SourceEventArgs.GetException()
    Write-Warning "FileSystemWatcher error; some changes may have been missed. Rescan the monitored folder. $($exception.Message)"
}
$watcher.EnableRaisingEvents = $true

Write-Host "SentinelPS metadata-only file behavior monitor" -ForegroundColor Cyan
Write-Host "Monitoring authorized folder: $root"
Write-Host "API: $ApiBase"
Write-Host "Press Ctrl+C to stop. No file contents are read and no files are modified." -ForegroundColor Yellow

try {
    while ($true) { Wait-Event -Timeout 1 | Out-Null }
}
finally {
    $watcher.EnableRaisingEvents = $false
    foreach ($subscription in @($created, $changed, $deleted, $renamed, $watcherError)) {
        if ($null -ne $subscription) {
            Unregister-Event -SubscriptionId $subscription.SubscriptionId -ErrorAction SilentlyContinue
            if ($null -ne $subscription.Action) {
                Remove-Job -Id $subscription.Action.Id -Force -ErrorAction SilentlyContinue
            }
        }
    }
    $watcher.Dispose()
}
