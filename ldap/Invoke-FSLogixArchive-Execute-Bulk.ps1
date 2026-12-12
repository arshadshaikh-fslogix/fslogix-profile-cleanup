<#
.SYNOPSIS
Safely moves disabled users' FSLogix profile folders into a dated archive.

.DESCRIPTION
Run locally on the FSLogix file server. Uses LDAP/System.DirectoryServices (no
ActiveDirectory module), SMB open-handle checks, local mounted-image checks,
inventory comparisons, per-user isolation, and explicit batch authorization.
This script never deletes profile data. It cannot validate RDS sessions on
remote session hosts; the operator must do that and pass -RdsSessionsValidated.

.PARAMETER CsvPath
One UserId per line, or a CSV with a UserId header. Defaults to C:\Temp\users.csv.

.PARAMETER ProfileShare
UNC path of the FSLogix profile share (defaults to VHDLocations from the FSLogix registry
key). The script must run locally on the file server that hosts it.

.PARAMETER FileServer
File server host name, only needed when it cannot be read from the UNC path (alias or DFS).

.PARAMETER FolderNameFormat
SID_UserId (default) or UserId_SID, matching FlipFlopProfileDirectoryName.

.PARAMETER LogRoot
Folder for the transcript and CSV reports. Default C:\Temp\FSLogixCleanupLogs.

.PARAMETER ArchiveDate
Archive folder date in yyyyMMdd form. Defaults to the local current date.

.PARAMETER RdsSessionsValidated
Required to execute. Confirms the operator checked for sessions on every
relevant RDS host. The confirmation is recorded in the report and transcript.

.PARAMETER WhatIf
Performs all checks and reports which move would be attempted, without moving.

.EXAMPLE
.\Invoke-FSLogixArchive-Execute-Bulk.ps1 -CsvPath C:\Temp\users.csv -ProfileShare \\fs01\FSLogix_Profiles -WhatIf

.EXAMPLE
.\Invoke-FSLogixArchive-Execute-Bulk.ps1 -CsvPath C:\Temp\users.csv -ProfileShare \\fs01\FSLogix_Profiles -RdsSessionsValidated
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$CsvPath = 'C:\Temp\users.csv',

    [Parameter()]
    [string]$ProfileShare,

    [Parameter()]
    [string]$FileServer,

    [Parameter()]
    [ValidateSet('SID_UserId','UserId_SID')]
    [string]$FolderNameFormat = 'SID_UserId',

    [Parameter()]
    [string]$LogRoot = 'C:\Temp\FSLogixCleanupLogs',

    [Parameter()]
    [ValidatePattern('^\d{8}$')]
    [string]$ArchiveDate = (Get-Date -Format 'yyyyMMdd'),

    [Parameter()]
    [switch]$RdsSessionsValidated
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ---------------- ENVIRONMENT HELPERS ----------------

function Get-ProfileFolderName {
    param([string]$Sid, [string]$UserName, [string]$Format)
    if ($Format -eq 'UserId_SID') { return "${UserName}_${Sid}" }
    return "${Sid}_${UserName}"
}

function Resolve-ProfileShare {
    param([string]$Share)
    if ([string]::IsNullOrWhiteSpace($Share)) {
        $reg = Get-ItemProperty 'HKLM:\SOFTWARE\FSLogix\Profiles' -ErrorAction SilentlyContinue
        $prop = if ($reg) { $reg.PSObject.Properties['VHDLocations'] } else { $null }
        if ($prop -and $prop.Value) { $Share = @($prop.Value)[0] }
    }
    if ([string]::IsNullOrWhiteSpace($Share)) {
        throw 'No profile share found. Pass -ProfileShare (for example \\fs01\FSLogix_Profiles).'
    }
    return $Share.TrimEnd('\')
}

function Get-ShareHostName {
    param([string]$Share, [string]$Override)
    if ($Override) { return $Override.Split('.')[0] }
    if ($Share -match '^\\\\([^\\]+)\\') { return $Matches[1].Split('.')[0] }
    return $env:COMPUTERNAME
}
$runId = Get-Date -Format 'yyyyMMdd_HHmmss'
$null = New-Item -ItemType Directory -Path $logRoot -Force -WhatIf:$false
$detailPath = Join-Path $logRoot "FSLogixArchive_Detail_$runId.csv"
$summaryPath = Join-Path $logRoot "FSLogixArchive_Summary_$runId.csv"
$transcriptPath = Join-Path $logRoot "FSLogixArchive_Transcript_$runId.log"
$transcriptStarted = $false
$results = [System.Collections.Generic.List[object]]::new()

function Stop-Run([string]$Message) { throw $Message }

function Get-UserIds([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Stop-Run "Input file not found: $Path" }
    $lines = @(Get-Content -LiteralPath $Path | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($lines.Count -eq 0) { Stop-Run 'Input file contains no user IDs.' }
    if ($lines[0] -match '^(?i:UserId)\s*,?$') {
        $rows = @(Import-Csv -LiteralPath $Path)
        if (-not $rows -or -not ($rows[0].PSObject.Properties.Name -contains 'UserId')) { Stop-Run 'CSV must contain a UserId header.' }
        $values = @($rows | ForEach-Object { ([string]$_.UserId).Trim() } | Where-Object { $_ })
    } else {
        $values = @($lines | Where-Object { $_ -notmatch '^(?i:UserId)$' } | ForEach-Object { ($_ -split ',')[0].Trim().Trim('"') } | Where-Object { $_ })
    }
    $ids = @($values | Select-Object -Unique)
    if ($ids.Count -eq 0) { Stop-Run 'No valid UserIds found in input file.' }
    if ($ids.Count -ne $values.Count) { Write-Warning 'Duplicate UserIds were removed from the batch.' }
    foreach ($id in $ids) { if ($id -notmatch '^[A-Za-z0-9._-]+$') { Stop-Run "Invalid UserId value: $id" } }
    # Return each ID as a pipeline item; a unary-comma return nests the array and
    # makes a multi-user input look like one username (and one batch entry).
    return $ids
}

function Get-LdapUser([string]$UserId) {
    Add-Type -AssemblyName System.DirectoryServices
    $root = [ADSI]'LDAP://RootDSE'
    $baseDn = [string]$root.defaultNamingContext
    if (-not $baseDn) { throw 'LDAP RootDSE did not return defaultNamingContext.' }
    $entry = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$baseDn")
    $searcher = [System.DirectoryServices.DirectorySearcher]::new($entry)
    # UserId validation excludes control characters; escape LDAP filter metacharacters explicitly.
    $escaped = $UserId.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
    $searcher.Filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$escaped))"
    $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
    $searcher.PropertiesToLoad.Add('objectSid') | Out-Null
    $searcher.PropertiesToLoad.Add('userAccountControl') | Out-Null
    $searcher.PropertiesToLoad.Add('sAMAccountName') | Out-Null
    $found = @($searcher.FindAll())
    if ($found.Count -ne 1) { throw "LDAP lookup returned $($found.Count) users; exactly one is required." }
    $p = $found[0].Properties
    if (-not $p['objectsid'] -or -not $p['useraccountcontrol']) { throw 'LDAP record is missing SID or userAccountControl.' }
    $sid = [System.Security.Principal.SecurityIdentifier]::new([byte[]]$p['objectsid'][0],0).Value
    $uac = [int]$p['useraccountcontrol'][0]
    [pscustomobject]@{ Sid=$sid; Disabled=(($uac -band 2) -ne 0) }
}

function Get-ProfileInventory([string]$Path) {
    $files = 0L; $dirs = 0L; $bytes = 0L
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        $current = $stack.Pop()
        foreach ($item in Get-ChildItem -LiteralPath $current -Force) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point found in profile inventory: $($item.FullName)" }
            if ($item.PSIsContainer) { $dirs++; $stack.Push($item.FullName) }
            else { $files++; $bytes += [int64]$item.Length }
        }
    }
    [pscustomobject]@{ Files=$files; Folders=$dirs; Bytes=$bytes }
}

function Test-NoSmbOpenHandles([string]$Root, [string]$ProfileName) {
    if (-not (Get-Command Get-SmbOpenFile -ErrorAction SilentlyContinue)) { throw 'Get-SmbOpenFile is unavailable; cannot safely check SMB handles.' }
    $profileSegment = [regex]::Escape($ProfileName)
    $matches = @(Get-SmbOpenFile | Where-Object { ([string]$_.Path) -match "(?i)(?:^|[\\/])$profileSegment(?:[\\/]|$)" })
    if ($matches.Count) { throw "Found $($matches.Count) SMB open handle(s) for the profile." }
}

function Test-NoMountedProfileImage([string]$ProfilePath) {
    # Get-DiskImage requires an image path. Query the local Storage provider to enumerate attached images.
    $allImages = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName 'MSFT_DiskImage' -ErrorAction Stop)
    $images = @($allImages | Where-Object { $_.Attached -and $_.ImagePath -and ([string]$_.ImagePath).StartsWith($ProfilePath, [StringComparison]::OrdinalIgnoreCase) })
    if ($images.Count) { throw "Found $($images.Count) attached local disk image(s) under this profile." }
}

function New-ReportRow([string]$UserId) {
    # Initialize every report field up front (including PostBytes) to prevent the earlier property-assignment failure.
    [pscustomobject][ordered]@{
        RunId=$runId; Timestamp=(Get-Date).ToString('o'); Server=$Server; UserId=$UserId; Sid=''; SourcePath=''; ArchivePath=''
        Status='Pending'; Reason=''; RdsSessionsValidated=[bool]$RdsSessionsValidated
        PreFiles=$null; PreFolders=$null; PreBytes=$null; PostFiles=$null; PostFolders=$null; PostBytes=$null
        SourceAbsent=$null; ArchivePresent=$null; InventoryMatch=$null
    }
}

try {
    Start-Transcript -LiteralPath $transcriptPath -Force -WhatIf:$false | Out-Null
    $transcriptStarted = $true
    $parsedArchiveDate = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($ArchiveDate, 'yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsedArchiveDate)) {
        Stop-Run "ArchiveDate must be a real calendar date in yyyyMMdd format: $ArchiveDate"
    }
    $ids = @(Get-UserIds -Path $CsvPath)
    $root = Resolve-ProfileShare -Share $ProfileShare
    $Server = Get-ShareHostName -Share $root -Override $FileServer
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { Stop-Run "Profile root is unavailable from this file server: $root" }
    $archiveRoot = Join-Path $root "_InactiveArchive_$ArchiveDate"

    Write-Host "Batch: $($ids.Count) user(s); server: $Server; root: $root" -ForegroundColor Cyan
    Write-Host 'MANUAL GATE: Validate that every user has no active or disconnected RDS session on every relevant session host.' -ForegroundColor Yellow
    if (-not $WhatIfPreference -and -not $RdsSessionsValidated) { Stop-Run 'Execution requires -RdsSessionsValidated after manual validation on all relevant RDS session hosts.' }

    # Local SMB and mounted-image checks are meaningful only on the selected file server.
    if (-not [string]::Equals([Environment]::MachineName, $Server, [StringComparison]::OrdinalIgnoreCase)) {
        Stop-Run "Run this script locally on $Server. Current computer is $([Environment]::MachineName); remote SMB/image checks are not substituted."
    }

    foreach ($id in $ids) {
        $row = New-ReportRow -UserId $id
        $results.Add($row)
        try {
            $ad = Get-LdapUser -UserId $id
            $row.Sid = $ad.Sid
            if (-not $ad.Disabled) { throw 'LDAP account is enabled; only disabled accounts may be archived.' }
            $profileName = Get-ProfileFolderName -Sid $ad.Sid -UserName $id -Format $FolderNameFormat
            $row.SourcePath = Join-Path $root $profileName
            $row.ArchivePath = Join-Path $archiveRoot $profileName

            $archiveMatches = @()
            if (Test-Path -LiteralPath $root -PathType Container) {
                $archiveMatches = @(Get-ChildItem -LiteralPath $root -Directory -Force -Filter "_InactiveArchive_*" | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Directory -Force -ErrorAction Stop | Where-Object Name -eq $profileName })
            }
            if ($archiveMatches.Count) { $row.Status='AlreadyArchivedReview'; $row.Reason="Profile already exists in archive: $($archiveMatches[0].FullName). Reconcile manually; no move attempted."; continue }

            $sources = @(Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object Name -eq $profileName)
            if ($sources.Count -ne 1) { throw "Expected exactly one source folder named '$profileName'; found $($sources.Count)." }
            if (Test-Path -LiteralPath $row.ArchivePath) { throw "Archive destination already exists: $($row.ArchivePath)" }
            Test-NoSmbOpenHandles -Root $root -ProfileName $profileName
            Test-NoMountedProfileImage -ProfilePath $row.SourcePath
            $pre = Get-ProfileInventory -Path $row.SourcePath
            $row.PreFiles=$pre.Files; $row.PreFolders=$pre.Folders; $row.PreBytes=$pre.Bytes

            if ($WhatIfPreference) { $row.Status='WhatIfReady'; $row.Reason='All automated checks passed; no move performed because -WhatIf was specified.'; continue }
            $row.Status='Ready'
        } catch {
            $row.Status='Blocked'; $row.Reason=$_.Exception.Message
        }
    }

    $ready = @($results | Where-Object Status -eq 'Ready')
    $review = @($results | Where-Object Status -eq 'AlreadyArchivedReview')
    $blocked = @($results | Where-Object Status -eq 'Blocked')
    $would = @($results | Where-Object Status -eq 'WhatIfReady')
    if ($WhatIfPreference) { Write-Host "WhatIf complete: $($would.Count) ready, $($review.Count) already archived/review, $($blocked.Count) blocked." -ForegroundColor Cyan }
    elseif ($ready.Count -gt 0) {
        if ($ready.Count -ne $ids.Count) { Write-Warning "Only $($ready.Count) of $($ids.Count) users passed; other entries will be recorded and skipped." }
        $expected = "ARCHIVE $($ready.Count) USERS ON $($Server.ToUpperInvariant())"
        Write-Host "Only these users passed the repeated checks: $((@($ready.UserId)) -join ', ')" -ForegroundColor Yellow
        Write-Host "Type exactly: $expected" -ForegroundColor Yellow
        $answer = Read-Host 'Batch authorization'
        if ($answer -cne $expected) { foreach ($r in $ready) { $r.Status='Cancelled'; $r.Reason='Exact batch authorization phrase was not entered.' } }
        else {
            foreach ($row in $ready) {
                try {
                    # Repeat critical mutable-state checks immediately before each move.
                    $freshAd = Get-LdapUser -UserId $row.UserId
                    if (-not $freshAd.Disabled -or $freshAd.Sid -ne $row.Sid) { throw 'LDAP account state or SID changed after preflight; refusing move.' }
                    if (Test-Path -LiteralPath $row.ArchivePath) { throw 'Archive destination appeared after preflight; refusing move.' }
                    $freshSources = @(Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object Name -eq ([IO.Path]::GetFileName($row.SourcePath)))
                    if ($freshSources.Count -ne 1) { throw "Expected exactly one source folder immediately before move; found $($freshSources.Count)." }
                    if (-not (Test-Path -LiteralPath $row.SourcePath -PathType Container)) { throw 'Source profile disappeared after preflight.' }
                    Test-NoSmbOpenHandles -Root $root -ProfileName ([IO.Path]::GetFileName($row.SourcePath))
                    Test-NoMountedProfileImage -ProfilePath $row.SourcePath
                    $current = Get-ProfileInventory -Path $row.SourcePath
                    if ($current.Files -ne $row.PreFiles -or $current.Folders -ne $row.PreFolders -or $current.Bytes -ne $row.PreBytes) { throw 'Source inventory changed after preflight; refusing move.' }
                    if (-not (Test-Path -LiteralPath $archiveRoot)) { $null = New-Item -ItemType Directory -Path $archiveRoot -Force }
                    if ($PSCmdlet.ShouldProcess($row.SourcePath, "Move to $($row.ArchivePath)")) {
                        Move-Item -LiteralPath $row.SourcePath -Destination $row.ArchivePath -ErrorAction Stop
                        $row.SourceAbsent = -not (Test-Path -LiteralPath $row.SourcePath)
                        $row.ArchivePresent = Test-Path -LiteralPath $row.ArchivePath -PathType Container
                        if (-not $row.SourceAbsent -or -not $row.ArchivePresent) { throw 'Move location verification failed.' }
                        $post = Get-ProfileInventory -Path $row.ArchivePath
                        $row.PostFiles=$post.Files; $row.PostFolders=$post.Folders; $row.PostBytes=$post.Bytes
                        $row.InventoryMatch = ($row.PreFiles -eq $post.Files -and $row.PreFolders -eq $post.Folders -and $row.PreBytes -eq $post.Bytes)
                        if ($row.InventoryMatch) { $row.Status='ArchivedVerified'; $row.Reason='Moved and source/archive location and inventory checks passed.' }
                        else { $row.Status='ArchivedVerificationFailed'; $row.Reason='Folder moved, but post-move file/folder/byte counts differ; preserve archive and investigate.' }
                    } else { $row.Status='WhatIfReady'; $row.Reason='ShouldProcess declined or WhatIf suppressed the move.' }
                } catch {
                    # If move succeeded but verification failed, classify the actual location and never retry automatically.
                    if ((Test-Path -LiteralPath $row.ArchivePath) -and -not (Test-Path -LiteralPath $row.SourcePath)) { $row.Status='ArchivedVerificationFailed' }
                    else { $row.Status='Blocked' }
                    $row.Reason=$_.Exception.Message
                }
            }
        }
    } else { Write-Host 'No profiles passed all automated checks; no move was attempted.' -ForegroundColor Yellow }

    foreach ($row in $results) { $row.Timestamp=(Get-Date).ToString('o') }
    $results | Export-Csv -LiteralPath $detailPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    $summary = [pscustomobject][ordered]@{
        RunId=$runId; Timestamp=(Get-Date).ToString('o'); Server=$Server; CsvPath=$CsvPath; RequestedUsers=$ids.Count
        ArchivedVerified=@($results | Where-Object Status -eq 'ArchivedVerified').Count
        ArchivedVerificationFailed=@($results | Where-Object Status -eq 'ArchivedVerificationFailed').Count
        AlreadyArchivedReview=@($results | Where-Object Status -eq 'AlreadyArchivedReview').Count
        Blocked=@($results | Where-Object Status -eq 'Blocked').Count
        Cancelled=@($results | Where-Object Status -eq 'Cancelled').Count
        WhatIfReady=@($results | Where-Object Status -eq 'WhatIfReady').Count
        RdsSessionsValidated=[bool]$RdsSessionsValidated; ArchiveRoot=$archiveRoot; DetailCsv=$detailPath; Transcript=$transcriptPath
    }
    $summary | Export-Csv -LiteralPath $summaryPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    Write-Host "Detailed report: $detailPath`nSummary report:  $summaryPath`nTranscript:      $transcriptPath" -ForegroundColor Green
} catch {
    Write-Error $_
} finally {
    if ($transcriptStarted) { Stop-Transcript | Out-Null }
    if ($results.Count -gt 0) {
        foreach ($row in $results) { if ($row.Status -eq 'Pending') { $row.Status='RunAborted'; $row.Reason='Run stopped before per-user processing completed.' } }
        $results | Export-Csv -LiteralPath $detailPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    }
}
