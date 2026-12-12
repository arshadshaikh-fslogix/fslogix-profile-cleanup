<#
.SYNOPSIS
    Safely archives the FSLogix profile folder of a disabled Active Directory user.

.DESCRIPTION
    Runs a fixed set of safety checks and, only when -Execute is supplied, moves the
    user's FSLogix profile folder into a dated archive folder on the same share.
    Nothing is ever deleted. Without -Execute the script is a dry run.

    Checks performed per user (any failure skips that user):
      1. AD account exists and is DISABLED
      2. Profile folder found under the profile root (<sam>_<SID> or <SID>_<sam>)
      3. No VHD/VHDX of the profile is mounted on this server
      4. No open SMB handles on the profile folder
      5. Archive destination does not already exist
    After a move, file count and size are compared with the pre-move numbers.

.PARAMETER UserId
    sAMAccountName(s) to archive. Accepts several values and pipeline input.

.PARAMETER ProfileRoot
    Root of the FSLogix profile share (local path or UNC). When omitted, the first
    VHDLocations entry from HKLM:\SOFTWARE\FSLogix\Profiles is used.

.PARAMETER ArchiveFolderPrefix
    Prefix for the dated archive folder created under ProfileRoot.
    Default: _InactiveArchive  ->  _InactiveArchive_yyyyMMdd

.PARAMETER LogPath
    Folder for transcript logs. Default: C:\Temp\FSLogixCleanupLogs

.PARAMETER Execute
    Perform the move. Without this switch the script only reports what it would do.

.EXAMPLE
    .\Invoke-FSLogixArchive.ps1 -UserId 1740.SamC
    Dry run for one user.

.EXAMPLE
    .\Invoke-FSLogixArchive.ps1 -UserId 1740.SamC -Execute
    Archive the profile of one user.

.EXAMPLE
    Get-Content .\leavers.txt | .\Invoke-FSLogixArchive.ps1 -ProfileRoot \\fs01\FSLogix_Profiles -Execute
    Bulk archive from a list, explicit share.

.NOTES
    Requires: Windows PowerShell 5.1+, ActiveDirectory module (RSAT), SmbShare module.
    Run elevated, ON THE FILE SERVER that hosts the share (the VHD mount and SMB
    open-file checks are only meaningful there).
    Version: 2.0.0
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [Alias('SamAccountName', 'User')]
    [string[]]$UserId,

    [string]$ProfileRoot,

    [string]$ArchiveFolderPrefix = '_InactiveArchive',

    [string]$LogPath = 'C:\Temp\FSLogixCleanupLogs',

    [switch]$Execute
)

begin {
    $ErrorActionPreference = 'Stop'
    $results = New-Object System.Collections.Generic.List[object]
    $stamp   = Get-Date -Format 'yyyyMMdd'

    foreach ($m in 'ActiveDirectory', 'SmbShare') {
        if (-not (Get-Module -ListAvailable -Name $m)) {
            throw "Required module '$m' is not installed."
        }
        Import-Module $m -ErrorAction Stop
    }

    if (-not $ProfileRoot) {
        $reg = Get-ItemProperty 'HKLM:\SOFTWARE\FSLogix\Profiles' -ErrorAction SilentlyContinue
        if ($reg -and $reg.VHDLocations) { $ProfileRoot = @($reg.VHDLocations)[0] }
    }
    if (-not $ProfileRoot -or -not (Test-Path -LiteralPath $ProfileRoot)) {
        throw "ProfileRoot not found ('$ProfileRoot'). Pass -ProfileRoot explicitly."
    }
    $ProfileRoot = $ProfileRoot.TrimEnd('\')
    $archiveRoot = Join-Path $ProfileRoot "${ArchiveFolderPrefix}_$stamp"

    if (-not (Test-Path -LiteralPath $LogPath)) { New-Item -ItemType Directory -Path $LogPath -Force | Out-Null }
    $logFile = Join-Path $LogPath "FSLogix_Archive_${stamp}_$(Get-Date -Format 'HHmmss').log"
    Start-Transcript -Path $logFile | Out-Null

    $mode = if ($Execute) { 'EXECUTE' } else { 'DRY RUN' }
    Write-Host "`n===== FSLogix Archival Started ($mode) =====" -ForegroundColor Cyan
    Write-Host "Profile root : $ProfileRoot"
    Write-Host "Archive root : $archiveRoot"

    function Get-FolderStats ([string]$Path) {
        $files = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue)
        [pscustomobject]@{
            Files = $files.Count
            Bytes = [long](($files | Measure-Object Length -Sum).Sum)
        }
    }
}

process {
    foreach ($user in $UserId) {
        $r = [ordered]@{ User = $user; SID = $null; Status = 'Skipped'; Reason = ''; Source = $null; Destination = $null }
        Write-Host "`n--- $user ---" -ForegroundColor Cyan
        try {
            # 1. AD account must exist and be disabled
            $ad = Get-ADUser -Identity $user -Properties Enabled, SID
            $sid = $ad.SID.Value
            $r.SID = $sid
            Write-Host "SID: $sid | Enabled: $($ad.Enabled)"
            if ($ad.Enabled) { throw 'AD account is still ENABLED. Disable it first.' }

            # 2. Locate profile folder (handles FlipFlop naming too)
            $folder = @(Get-ChildItem -LiteralPath $ProfileRoot -Directory -Force |
                Where-Object { $_.Name -in "${user}_$sid", "${sid}_$user" })
            if ($folder.Count -eq 0) { throw "No profile folder named '${user}_$sid' under $ProfileRoot." }
            if ($folder.Count -gt 1) { throw 'More than one matching profile folder found; resolve manually.' }
            $src = $folder[0].FullName
            $dst = Join-Path $archiveRoot $folder[0].Name
            $r.Source = $src; $r.Destination = $dst
            Write-Host "Profile identified: $src" -ForegroundColor Green

            # 3. VHD/VHDX must not be mounted here
            $mounted = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_DiskImage |
                Where-Object { $_.Attached -and ($_.ImagePath -like "$src*" -or $_.ImagePath -like "*${sid}*") })
            if ($mounted.Count -gt 0) { throw 'VHD/VHDX is currently attached.' }
            Write-Host 'VHD/VHDX check passed.' -ForegroundColor Green

            # 4. No open SMB handles
            $open = @(Get-SmbOpenFile -ErrorAction SilentlyContinue |
                Where-Object { $_.Path -like "$src*" -or $_.Path -like "*${user}_$sid*" })
            if ($open.Count -gt 0) { throw "$($open.Count) open SMB handle(s) on the profile (user: $($open[0].ClientUserName))." }
            Write-Host 'SMB handle check passed.' -ForegroundColor Green

            # 5. Destination must be free
            if (Test-Path -LiteralPath $dst) { throw "Destination already exists: $dst" }

            Write-Host "`nSOURCE:      $src"
            Write-Host "DESTINATION: $dst"

            if (-not $Execute) {
                $r.Status = 'DryRun'; $r.Reason = 'All checks passed; nothing moved.'
                Write-Host 'DRY RUN: no files or folders were moved.' -ForegroundColor Yellow
            }
            else {
                $r.Status = 'Failed'   # stays Failed unless verification below succeeds
                $before = Get-FolderStats $src
                if (-not (Test-Path -LiteralPath $archiveRoot)) { New-Item -ItemType Directory -Path $archiveRoot | Out-Null }
                Move-Item -LiteralPath $src -Destination $dst

                # Post-move verification
                if (Test-Path -LiteralPath $src) { throw 'Source still exists after move.' }
                $after = Get-FolderStats $dst
                if ($before.Files -ne $after.Files -or $before.Bytes -ne $after.Bytes) {
                    throw "Verification mismatch. Before: $($before.Files) files/$($before.Bytes) B; after: $($after.Files) files/$($after.Bytes) B."
                }
                $r.Status = 'Archived'
                $r.Reason = "{0} files, {1:N1} MB verified" -f $after.Files, ($after.Bytes / 1MB)
                Write-Host "ARCHIVED: $dst ($($r.Reason))" -ForegroundColor Green
            }
        }
        catch {
            $r.Reason = $_.Exception.Message
            Write-Warning "$user : $($r.Reason)"
        }
        $results.Add([pscustomobject]$r)
    }
}

end {
    Write-Host "`n===== Summary =====" -ForegroundColor Cyan
    $results | Format-Table User, Status, Reason -AutoSize -Wrap | Out-String | Write-Host
    $csv = [IO.Path]::ChangeExtension($logFile, 'csv')
    $results | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    Write-Host "Log: $logFile`nCSV: $csv"
    Stop-Transcript | Out-Null
    $results
}
