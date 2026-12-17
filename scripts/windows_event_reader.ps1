$ErrorActionPreference = 'Stop'

$channel = $env:KG_EVENT_CHANNEL
$allowedIds = @{
    'Security' = @(4624, 4625, 4672, 4688, 4697, 4698, 4720, 4728, 4732, 4756)
    'System' = @(7045)
    'Microsoft-Windows-Sysmon/Operational' = @(1, 3, 12, 13, 14, 22)
    'Microsoft-Windows-Windows Defender/Operational' = @(1116, 1117, 1118, 1119, 1121, 1122, 1123, 1124, 1125, 1126, 1127, 1128, 5001, 5008)
}
if (-not $allowedIds.ContainsKey($channel)) { throw 'Unsupported Windows Event Log channel' }
$afterRecordId = [long]$env:KG_AFTER_RECORD_ID
$sinceMinutes = [int]$env:KG_SINCE_MINUTES
$maxEvents = [int]$env:KG_MAX_EVENTS
$includeCommandLine = $env:KG_INCLUDE_COMMAND_LINE -eq 'true'

$latestRecordId = 0
$hasLatestRecord = $false
try {
    $latest = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop
    if ($latest) {
        $latestRecordId = [long]$latest.RecordId
        $hasLatestRecord = $true
    }
} catch {
    if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
}
$recordIdReset = $afterRecordId -gt 0 -and (-not $hasLatestRecord -or $latestRecordId -lt $afterRecordId)
$queryAfterRecordId = if ($recordIdReset) { 0 } else { $afterRecordId }

$records = @()
try {
    if ($queryAfterRecordId -gt 0) {
        $idPredicate = ($allowedIds[$channel] | ForEach-Object { "EventID=$($_)" }) -join ' or '
        $xpath = "*[System[($idPredicate) and EventRecordID > $queryAfterRecordId]]"
        $records = @(Get-WinEvent -LogName $channel -FilterXPath $xpath -MaxEvents $maxEvents -ErrorAction Stop)
    } else {
        $filter = @{
            LogName = $channel
            StartTime = (Get-Date).AddMinutes(-$sinceMinutes)
            Id = $allowedIds[$channel]
        }
        $records = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $maxEvents -ErrorAction Stop)
    }
} catch {
    if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
}

$dataNames = @(
    'TargetUserName', 'SubjectUserName', 'MemberName', 'GroupName', 'TaskName', 'TargetObject', 'User', 'IpAddress', 'SourceIp',
    'SourceAddress', 'DestinationIp', 'DestinationAddress', 'DestinationPort', 'DestPort',
    'Image', 'NewProcessName', 'ProcessName', 'ParentImage', 'ParentProcessName', 'CommandLine',
    'ProcessCommandLine', 'QueryName', 'ServiceName', 'ServiceFileName', 'ImagePath'
)
$outputRecords = @(
    foreach ($record in ($records | Sort-Object RecordId)) {
        $fields = @{}
        $eventXml = [xml]$record.ToXml()
        if ($channel -ne 'Microsoft-Windows-Windows Defender/Operational') {
            foreach ($item in $eventXml.Event.EventData.Data) {
                $name = $item.GetAttribute('Name')
                if ($dataNames -contains $name -and ($includeCommandLine -or $name -notin @('CommandLine', 'ProcessCommandLine'))) {
                    $value = [string]$item.InnerText
                    $limit = if ($name -in @('CommandLine', 'ProcessCommandLine')) { 2000 } else { 512 }
                    if ($value.Length -le $limit) { $fields[$name] = $value }
                }
            }
        }
        [ordered]@{
            channel = $channel
            record_id = [long]$record.RecordId
            event_id = [int]$record.Id
            time_created = $record.TimeCreated.ToUniversalTime().ToString('o')
            computer = [string]$record.MachineName
            event_data = $fields
        }
    }
)

$truncated = $records.Count -ge $maxEvents
$highWatermark = $latestRecordId
if ($truncated -and $records.Count) {
    $highWatermark = [long](($records | Measure-Object -Property RecordId -Maximum).Maximum)
}
$result = [ordered]@{
    records = $outputRecords
    high_watermark = $highWatermark
    truncated = $truncated
    record_id_reset = $recordIdReset
}
[Console]::Out.WriteLine((ConvertTo-Json -InputObject $result -Depth 6 -Compress))
