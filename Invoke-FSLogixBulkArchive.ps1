<#
.SYNOPSIS
    Bulk-archives FSLogix profile folders of disabled AD users listed in a CSV file.

.DESCRIPTION
    All-or-nothing safety model:
      1. Every user in the CSV is pre-checked (AD disabled, exact Username_SID folder,
         no mounted VHD/VHDX, no open SMB handles, destination free).
      2. If ANY user fails, the whole batch aborts and nothing is moved.
      3. Without -Execute the script stops after the pre-check report (dry run).
      4. With -Execute you must type ARCHIVE to confirm. SMB handles are re-checked
         immediately before each move; file count and size are verified after it.
      5. If a move fails, remaining users are marked NotAttempted and the run stops.
         Users already archived are NOT rolled back automatically.
    Nothing is ever deleted. AD accounts are never changed.

.PARAMETER CsvPath
    CSV with a UserId column (sAMAccountName). Optional ApprovedForArchive column:
    when present every row must say Yes. See -RequireApproval.

.PARAMETER ProfileRoot
    FSLogix profile share. Defaults to the first VHDLocations value in
    HKLM:\SOFTWARE\FSLogix\Profiles on this machine.

.PARAMETER FileServer
    File server that hosts the share. When given, the VHD and SMB checks run against it
    through a CIM session (use this when running from a management machine). When
    omitted the checks run locally, so run the script ON the file server.

.PARAMETER ArchiveFolderPrefix
    Archive folder prefix under ProfileRoot. Default: _InactiveArchive (-> _InactiveArchive_yyyyMMdd)

.PARAMETER LogDirectory
    Folder for the transcript and CSV report. Default: C:\Temp\FSLogixCleanupLogs

.PARAMETER RequireApproval
    Make the ApprovedForArchive column mandatory (every row must be Yes).

.PARAMETER Execute
    Perform the archival. Without it the script is a dry run.

.EXAMPLE
    .\Invoke-FSLogixBulkArchive.ps1 -CsvPath C:\Temp\users.csv
    Dry run.

.EXAMPLE
    .\Invoke-FSLogixBulkArchive.ps1 -CsvPath C:\Temp\users.csv -FileServer fs01 -ProfileRoot \\fs01\FSLogix_Profiles -Execute
    Archive from a management machine.

.NOTES
    Requires Windows PowerShell 5.1+, ActiveDirectory and SmbShare modules, elevation.
    The VHD check only covers the file server; confirm sign-out on all session hosts.
    Version: 1.0.0
#>
[CmdletBinding()]
param(
    [string]$CsvPath = 'C:\Temp\users.csv',
    [string]$ProfileRoot,
    [string]$FileServer,
    [string]$ArchiveFolderPrefix = '_InactiveArchive',
    [string]$LogDirectory = 'C:\Temp\FSLogixCleanupLogs',
    [switch]$RequireApproval,
    [switch]$Execute
)

$ErrorActionPreference = 'Stop'
$stamp       = Get-Date -Format 'yyyyMMdd_HHmmss'
$cimSession  = $null
$transcribing = $false

function Get-FolderStats ([string]$Path) {
    $files = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue)
    [pscustomobject]@{ Files = $files.Count; Bytes = [long](($files | Measure-Object Length -Sum).Sum) }
}

function Save-Report ($Rows, [string]$Path) {
    $Rows | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
}

try {
    New-Item -Path $LogDirectory -ItemType Directory -Force | Out-Null
    $transcript = Join-Path $LogDirectory "FSLogix_Bulk_$stamp.log"
    $reportFile = Join-Path $LogDirectory "FSLogix_Bulk_Report_$stamp.csv"
    Start-Transcript -Path $transcript | Out-Null
    $transcribing = $true

    foreach ($m in 'ActiveDirectory', 'SmbShare') {
        if (-not (Get-Module -ListAvailable -Name $m)) { throw "Required module '$m' is not installed." }
        Import-Module $m -ErrorAction Stop
    }

    # ---- Input validation -------------------------------------------------
    if (-not $ProfileRoot) {
        $reg = Get-ItemProperty 'HKLM:\SOFTWARE\FSLogix\Profiles' -ErrorAction SilentlyContinue
        if ($reg -and $reg.VHDLocations) { $ProfileRoot = @($reg.VHDLocations)[0] }
    }
    if (-not $ProfileRoot -or -not (Test-Path -LiteralPath $ProfileRoot)) {
        throw "Profile share not found or inaccessible ('$ProfileRoot'). Pass -ProfileRoot."
    }
    $ProfileRoot = $ProfileRoot.TrimEnd('\')
    $archiveRoot = Join-Path $ProfileRoot "${ArchiveFolderPrefix}_$(Get-Date -Format 'yyyyMMdd')"

    if (-not (Test-Path -LiteralPath $CsvPath)) { throw "CSV file not found: $CsvPath" }
    $rows = @(Import-Csv -LiteralPath $CsvPath)
    if ($rows.Count -eq 0) { throw 'CSV contains no users.' }
    if (-not ($rows[0].PSObject.Properties.Name -contains 'UserId')) { throw "CSV must have a 'UserId' header." }
    if ($rows | Where-Object { [string]::IsNullOrWhiteSpace($_.UserId) }) { throw 'CSV contains an empty UserId.' }

    $hasApproval = $rows[0].PSObject.Properties.Name -contains 'ApprovedForArchive'
    if ($RequireApproval -and -not $hasApproval) { throw "-RequireApproval set but CSV has no 'ApprovedForArchive' column." }

    $userIds = @($rows | ForEach-Object { $_.UserId.Trim() })
    if (@($userIds | Sort-Object -Unique).Count -ne $userIds.Count) { throw 'Duplicate UserId entries found in CSV.' }

    $mode = if ($Execute) { 'EXECUTE' } else { 'DRY RUN' }
    Write-Host "`n===== FSLOGIX BULK ARCHIVAL ($mode) =====" -ForegroundColor Cyan
    Write-Host "Users in CSV : $($userIds.Count)"
    Write-Host "Profile root : $ProfileRoot"
    Write-Host "Archive root : $archiveRoot"

    if ($FileServer) {
        $cimSession = New-CimSession -ComputerName $FileServer
        Write-Host "Checks run against file server: $FileServer"
    }
    else {
        Write-Host 'Checks run on THIS machine; it must be the file server.' -ForegroundColor Yellow
    }
    $cim = @{}; if ($cimSession) { $cim.CimSession = $cimSession }

    # One query each, reused for every user
    $allImages  = @(Get-CimInstance @cim -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_DiskImage | Where-Object { $_.Attached })
    $allFolders = @(Get-ChildItem -LiteralPath $ProfileRoot -Directory -Force)

    # ---- Pre-check every user ---------------------------------------------
    $results = @(
        for ($n = 0; $n -lt $rows.Count; $n++) {
            $userId = $userIds[$n]
            Write-Host "`nChecking: $userId" -ForegroundColor Cyan
            $o = [pscustomobject][ordered]@{ UserId = $userId; SID = ''; SourcePath = ''; DestinationPath = ''; Status = 'PrecheckFailed'; Message = '' }
            try {
                if ($hasApproval) {
                    if ("$($rows[$n].ApprovedForArchive)".Trim() -ne 'Yes') {
                        throw 'ApprovedForArchive is not "Yes".'
                    }
                }
                $ad = Get-ADUser -Identity $userId -Properties Enabled, SID
                $o.SID = $ad.SID.Value
                if ($ad.Enabled) { throw 'AD account is ENABLED. Disable it first.' }

                $match = @($allFolders | Where-Object { $_.Name -in "${userId}_$($o.SID)", "$($o.SID)_$userId" })
                if ($match.Count -ne 1) { throw "Expected one exact profile folder, found $($match.Count)." }
                $folder = $match[0]
                $o.SourcePath = $folder.FullName

                if (@($allImages | Where-Object { $_.ImagePath -like "*$($folder.Name)*" }).Count -gt 0) {
                    throw 'Matching mounted VHD/VHDX detected on the file server.'
                }

                $handles = @(Get-SmbOpenFile @cim | Where-Object { $_.Path -like "*$($folder.Name)*" })
                if ($handles.Count -gt 0) {
                    $who = ($handles | ForEach-Object { "$($_.ClientUserName)@$($_.ClientComputerName)" } | Sort-Object -Unique) -join '; '
                    throw "SMB handles detected: $who"
                }

                $o.DestinationPath = Join-Path $archiveRoot $folder.Name
                if (Test-Path -LiteralPath $o.DestinationPath) { throw 'Archive destination already exists.' }

                $o.Status = 'PrecheckPassed'; $o.Message = 'All automated pre-checks passed.'
                Write-Host "PASS: $userId" -ForegroundColor Green
            }
            catch {
                $o.Message = $_.Exception.Message
                Write-Host "FAIL: $userId - $($o.Message)" -ForegroundColor Red
            }
            $o
        }
    )

    Save-Report $results $reportFile
    Write-Host "`n===== PRECHECK SUMMARY =====" -ForegroundColor Cyan
    $results | Format-Table UserId, SID, Status, Message -AutoSize -Wrap | Out-String | Write-Host

    $failed = @($results | Where-Object Status -ne 'PrecheckPassed')
    if ($failed.Count -gt 0) {
        Write-Host 'BATCH ABORTED. No profiles have been moved.' -ForegroundColor Red
        Write-Host "$($failed.Count) of $($results.Count) user(s) failed validation. Report: $reportFile"
        throw 'Bulk archival stopped because pre-checks failed.'
    }

    if (-not $Execute) {
        Write-Host "DRY RUN SUCCESSFUL: all $($results.Count) users passed. NO PROFILES HAVE BEEN MOVED." -ForegroundColor Yellow
        Write-Host "Report: $reportFile"
        Write-Host 'Re-run with -Execute after reviewing the report.'
        return
    }

    # ---- Confirmation -----------------------------------------------------
    $results | Format-Table UserId, SourcePath, DestinationPath -AutoSize -Wrap | Out-String | Write-Host
    $answer = Read-Host "Type ARCHIVE (capitals) to proceed with all $($results.Count) users"
    if ($answer -cne 'ARCHIVE') { throw 'Execution cancelled by administrator.' }

    New-Item -Path $archiveRoot -ItemType Directory -Force | Out-Null

    # ---- Archive ----------------------------------------------------------
    $stop = $false
    foreach ($r in $results) {
        if ($stop) { $r.Status = 'NotAttempted'; $r.Message = 'Skipped because an earlier user failed.'; continue }
        Write-Host "`nArchiving $($r.UserId)" -ForegroundColor Cyan
        try {
            $leaf = Split-Path $r.SourcePath -Leaf
            if (@(Get-SmbOpenFile @cim | Where-Object { $_.Path -like "*$leaf*" }).Count -gt 0) { throw 'SMB handles appeared after pre-check.' }
            if (-not (Test-Path -LiteralPath $r.SourcePath)) { throw 'Source profile no longer exists.' }
            if (Test-Path -LiteralPath $r.DestinationPath) { throw 'Destination already exists.' }

            $before = Get-FolderStats $r.SourcePath
            Move-Item -LiteralPath $r.SourcePath -Destination $archiveRoot
            if ((Test-Path -LiteralPath $r.SourcePath) -or -not (Test-Path -LiteralPath $r.DestinationPath)) { throw 'Post-move verification failed.' }
            $after = Get-FolderStats $r.DestinationPath
            if ($before.Files -ne $after.Files -or $before.Bytes -ne $after.Bytes) {
                throw "Count/size mismatch. Before: $($before.Files) files/$($before.Bytes) B; after: $($after.Files) files/$($after.Bytes) B."
            }
            $r.Status = 'Archived'
            $r.Message = '{0} files, {1:N1} MB verified.' -f $after.Files, ($after.Bytes / 1MB)
            Write-Host "SUCCESS: $($r.UserId)" -ForegroundColor Green
        }
        catch {
            $r.Status = 'ExecutionFailed'; $r.Message = $_.Exception.Message
            Write-Host "FAILED: $($r.UserId) - $($r.Message)" -ForegroundColor Red
            $stop = $true
        }
        Save-Report $results $reportFile   # progress saved after every user
    }

    Save-Report $results $reportFile
    Write-Host "`n===== FINAL SUMMARY =====" -ForegroundColor Cyan
    $results | Format-Table UserId, Status, Message -AutoSize -Wrap | Out-String | Write-Host
    Write-Host "Archive location: $archiveRoot`nReport: $reportFile`nTranscript: $transcript"
    if ($stop) { throw 'Execution stopped after a failure. Already archived users were NOT rolled back; reconcile the report.' }
}
catch {
    Write-Host "`nBATCH ERROR: $($_.Exception.Message)" -ForegroundColor Red
    throw
}
finally {
    if ($cimSession) { Remove-CimSession $cimSession }
    if ($transcribing) { Stop-Transcript | Out-Null }
}
