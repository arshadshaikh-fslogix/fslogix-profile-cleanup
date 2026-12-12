<#
.SYNOPSIS
    Archives one disabled FSLogix profile from the FSLogix profile share.
.DESCRIPTION
    Run locally on the file server hosting the profile share, as an administrator.
    Uses LDAP/.NET DirectoryServices; the ActiveDirectory PowerShell module is
    not required. Validates the exact profile folder, checks SMB handles and
    locally attached VHD/VHDX images, asks the operator to confirm RDS checks,
    inventories the profile, then moves it into a same-share archive folder.
    No profile is permanently deleted. SMB handles are never forcibly closed.
.NOTES
    Folder convention is set by -FolderNameFormat (default SID_UserId).
    RDS sessions must be checked manually on every relevant session host.
    The VHD/VHDX check only detects images attached locally to this file server.
    Run -WhatIf first. Review the dry-run report and change approval before
    allowing a real move.
#>
[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
param(
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$UserId,

    # UNC path of the FSLogix profile share. Defaults to VHDLocations from the FSLogix registry key.
    [Parameter()]
    [string]$ProfileShare,

    # File server hosting the share, when it cannot be read from the UNC path (alias or DFS).
    [Parameter()]
    [string]$FileServer,

    [Parameter()]
    [ValidateSet('SID_UserId','UserId_SID')]
    [string]$FolderNameFormat = 'SID_UserId',

    [Parameter()]
    [string]$LogRoot = 'C:\Temp\FSLogixCleanupLogs'
)

Set-StrictMode -Version Latest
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
$Stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$SafeUser = $UserId -replace '[^a-zA-Z0-9._-]','_'
$Transcript = Join-Path $LogRoot "FSLogix_Execute_${SafeUser}_${Stamp}.log"
$CsvReport = Join-Path $LogRoot "FSLogix_Execute_${SafeUser}_${Stamp}.csv"
$transcriptStarted = $false

function Write-Status {
    param([string]$Message,[ValidateSet('INFO','PASS','WARN','FAIL')][string]$Level='INFO')
    $color = switch ($Level) {
        'PASS' {'Green'} 'WARN' {'Yellow'} 'FAIL' {'Red'} default {'Cyan'}
    }
    Write-Host "[$Level] $Message" -ForegroundColor $color
}

function Get-LdapEscapedValue {
    param([string]$Value)
    $Value.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29').Replace([string][char]0,'\00')
}

function Get-FSLogixAdUser {
    param([string]$AccountName)
    $rootEntry = $null
    $domainEntry = $null
    $searcher = $null
    try {
        $rootEntry = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
        $domainDn = [string]$rootEntry.Properties['defaultNamingContext'].Value
        if ([string]::IsNullOrWhiteSpace($domainDn)) { throw 'LDAP RootDSE returned no defaultNamingContext.' }

        $domainEntry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domainDn")
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
        $searcher.Filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$(Get-LdapEscapedValue $AccountName)))"
        $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
        $searcher.PageSize = 500
        foreach ($p in @('samaccountname','objectsid','useraccountcontrol','distinguishedname')) {
            $null = $searcher.PropertiesToLoad.Add($p)
        }

        $result = $searcher.FindOne()
        if ($null -eq $result) { throw "AD user not found: $AccountName" }
        $p = $result.Properties
        if ($p['objectsid'].Count -lt 1 -or $p['useraccountcontrol'].Count -lt 1) {
            throw 'LDAP response did not contain objectSid and userAccountControl.'
        }

        $sid = New-Object System.Security.Principal.SecurityIdentifier([byte[]]$p['objectsid'][0],0)
        $uac = [int]$p['useraccountcontrol'][0]
        [pscustomobject]@{
            SamAccountName = [string]$p['samaccountname'][0]
            SID = $sid.Value
            Enabled = -not [bool]($uac -band 2)
            DistinguishedName = [string]$p['distinguishedname'][0]
        }
    }
    finally {
        if ($searcher) {$searcher.Dispose()}
        if ($domainEntry) {$domainEntry.Dispose()}
        if ($rootEntry) {$rootEntry.Dispose()}
    }
}

function Get-Inventory {
    param([string]$Path)
    $files = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction Stop)
    $dirs = @(Get-ChildItem -LiteralPath $Path -Directory -Recurse -Force -ErrorAction Stop)
    $bytes = ($files | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $bytes) {$bytes = [long]0}
    [pscustomobject]@{
        Files = $files.Count
        Folders = $dirs.Count
        Bytes = [long]$bytes
        GB = [math]::Round(([double]$bytes / 1GB),3)
    }
}

try {
    if (-not (Test-Path -LiteralPath $LogRoot)) {
        New-Item -Path $LogRoot -ItemType Directory -Force -WhatIf:$false | Out-Null
    }
    Start-Transcript -Path $Transcript -Force -WhatIf:$false | Out-Null
    $transcriptStarted = $true

    $ProfileShare = Resolve-ProfileShare -Share $ProfileShare
    $server = Get-ShareHostName -Share $ProfileShare -Override $FileServer
    if ($env:COMPUTERNAME -ine $server) {
        throw "Run locally on $server. Current host: $env:COMPUTERNAME"
    }
    if (-not (Test-Path -LiteralPath $ProfileShare -PathType Container)) {
        throw "Profile share inaccessible: $ProfileShare"
    }
    Write-Status "Share accessible and execution host is $server." 'PASS'

    Write-Status "Looking up '$UserId' through LDAP (no AD module required)."
    $ad = Get-FSLogixAdUser -AccountName $UserId
    if ($ad.SamAccountName -ine $UserId) {throw 'LDAP account name did not exactly match the requested UserId.'}
    if ($ad.Enabled) {throw "STOP: $UserId is enabled. No archival performed."}
    Write-Status "Account is disabled. SID: $($ad.SID)" 'PASS'

    # Naming convention is set by -FolderNameFormat (FlipFlopProfileDirectoryName naming).
    $folder = Get-ProfileFolderName -Sid $ad.SID -UserName $ad.SamAccountName -Format $FolderNameFormat
    $source = Join-Path $ProfileShare $folder
    if (-not (Test-Path -LiteralPath $source -PathType Container)) {
        $similar = @(Get-ChildItem -LiteralPath $ProfileShare -Directory -Force |
            Where-Object {$_.Name -like "*$($ad.SID)*" -or $_.Name -like "*$($ad.SamAccountName)*"})
        $names = if ($similar.Count) {$similar.Name -join '; '} else {'No similar folder found.'}
        throw "Exact profile folder '$folder' not found. $names No move performed."
    }
    $exact = @(Get-ChildItem -LiteralPath $ProfileShare -Directory -Force | Where-Object {$_.Name -ceq $folder})
    if ($exact.Count -ne 1) {throw "Expected exactly one exact profile folder; found $($exact.Count)." }
    Write-Status "Exact profile folder found: $source" 'PASS'

    # These checks must be run on the file server hosting the share.
    if (-not (Get-Command Get-SmbOpenFile -ErrorAction SilentlyContinue)) {
        throw 'Get-SmbOpenFile unavailable. Run locally on the file server with SMB management cmdlets installed.'
    }
    $handles = @(Get-SmbOpenFile -ErrorAction Stop | Where-Object {
        ([string]$_.Path).IndexOf($folder,[StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    if ($handles.Count) {
        $handles | Select-Object ClientUserName,ClientComputerName,Path | Format-Table -AutoSize | Out-Host
        throw "STOP: $($handles.Count) matching SMB handle(s). Resolve normally; script will not close handles."
    }
    Write-Status 'No matching SMB open handles.' 'PASS'

    $diskImages = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_DiskImage -ErrorAction Stop |
        Where-Object {$_.Attached -eq $true -and ([string]$_.ImagePath).IndexOf($folder,[StringComparison]::OrdinalIgnoreCase) -ge 0})
    if ($diskImages.Count) {
        $diskImages | Select-Object ImagePath,Attached | Format-Table -AutoSize | Out-Host
        throw "STOP: $($diskImages.Count) matching VHD/VHDX image(s) attached locally."
    }
    Write-Status 'No matching locally attached VHD/VHDX images.' 'PASS'

    Write-Status 'RDS session validation is manual and must cover every relevant session host.' 'WARN'
    $rdsAck = Read-Host 'Have you checked quser on ALL relevant RDS hosts, including disconnected sessions, and confirmed none for this user? Type YES'
    if ($rdsAck -cne 'YES') {throw 'RDS session validation not confirmed. No move performed.'}

    $archiveName = '_InactiveArchive_{0}' -f (Get-Date -Format 'yyyyMMdd')
    $archiveRoot = Join-Path $ProfileShare $archiveName
    $destination = Join-Path $archiveRoot $folder
    if (Test-Path -LiteralPath $destination) {throw "Destination already exists: $destination. No overwrite attempted."}

    Write-Status 'Building pre-move inventory. Large profiles may take time.'
    $pre = Get-Inventory -Path $source
    Write-Status "Pre-move inventory: $($pre.Files) files; $($pre.Folders) folders; $($pre.GB) GB." 'PASS'

    Write-Host "`nREVIEW BEFORE MOVE" -ForegroundColor Yellow
    [pscustomobject]@{
        UserId=$ad.SamAccountName; SID=$ad.SID; Server=$server
        Source=$source; Destination=$destination
        Files=$pre.Files; Folders=$pre.Folders; SizeGB=$pre.GB
    } | Format-List | Out-Host

    if ($WhatIfPreference) {
        Write-Status 'WhatIf requested: no folder or profile data will be changed.' 'WARN'
        $operation='WhatIfOnly'
    }
    else {
        $typed = Read-Host "To authorize this exact move, type ARCHIVE $UserId"
        if ($typed -cne "ARCHIVE $UserId") {throw 'Confirmation did not match. No move performed.'}

        if ($PSCmdlet.ShouldProcess($source,"Move to $destination")) {
            if (-not (Test-Path -LiteralPath $archiveRoot)) {
                New-Item -Path $archiveRoot -ItemType Directory -ErrorAction Stop | Out-Null
            }
            if (Test-Path -LiteralPath $destination) {throw 'Destination appeared before move. No move performed.'}
            Move-Item -LiteralPath $source -Destination $archiveRoot -ErrorAction Stop
            $operation='MoveCompleted'
            Write-Status 'Profile folder move command completed.' 'PASS'
        }
        else {$operation='Declined'}
    }

    $sourceAfter = Test-Path -LiteralPath $source
    $destinationAfter = Test-Path -LiteralPath $destination
    $post = $null
    $verification = 'NotRun'

    if ($operation -eq 'MoveCompleted') {
        if ($sourceAfter) {throw "Post-check failed: source still exists: $source"}
        if (-not $destinationAfter) {throw "Post-check failed: archive destination missing: $destination"}
        $post = Get-Inventory -Path $destination
        $same = ($pre.Files -eq $post.Files -and $pre.Folders -eq $post.Folders -and $pre.Bytes -eq $post.Bytes)
        if (-not $same) {
            $verification='Mismatch'
            Write-Status 'Post-move inventory mismatch. Investigate; do not close the change.' 'FAIL'
        } else {
            $verification='PASS'
            Write-Status 'Post-move verification passed: source absent, archive present, file/folder counts and byte total match.' 'PASS'
        }
    }

    [pscustomobject]@{
        Timestamp=Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Server=$server
        UserId=$ad.SamAccountName
        SID=$ad.SID
        DistinguishedName=$ad.DistinguishedName
        ProfileShare=$ProfileShare
        SourcePath=$source
        ArchivePath=$destination
        SMBHandles=$handles.Count
        LocallyAttachedImages=$diskImages.Count
        PreFiles=$pre.Files
        PostFiles=if ($post) {$post.Files} else {$null}
        PreFolders=$pre.Folders
        PostFolders=if ($post) {$post.Folders} else {$null}
        PreSizeGB=$pre.GB
        PostSizeGB=if ($post) {$post.GB} else {$null}
        SourceExistsAfter=$sourceAfter
        ArchiveExistsAfter=$destinationAfter
        Operation=$operation
        Verification=$verification
        RdsCheck='Operator confirmed manually'
    } | Export-Csv -LiteralPath $CsvReport -NoTypeInformation -Encoding UTF8 -WhatIf:$false

    Write-Status "CSV report: $CsvReport"
    Write-Status "Transcript: $Transcript"
    if ($operation -eq 'MoveCompleted' -and $verification -eq 'PASS') {
        Write-Status 'FINAL RESULT: ARCHIVAL COMPLETED; BASIC INVENTORY VERIFIED.' 'PASS'
    } elseif ($operation -eq 'WhatIfOnly') {
        Write-Status 'FINAL RESULT: WHATIF ONLY; NO CHANGES MADE.' 'WARN'
    } else {
        Write-Status "FINAL RESULT: $operation; verification=$verification" 'WARN'
    }
}
catch {
    Write-Status $_.Exception.Message 'FAIL'
    Write-Status 'STOP: Review the error. No automatic handle closure or disk detachment is attempted.' 'FAIL'
    throw
}
finally {
    if ($transcriptStarted) {
        try {Stop-Transcript | Out-Null} catch {}
    }
}
