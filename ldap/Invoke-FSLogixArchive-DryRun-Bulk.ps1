<#
.SYNOPSIS
    Bulk FSLogix profile archival pre-check / dry run.
.DESCRIPTION
    Reads UserId values from CSV, performs all-user prechecks, inventories each
    exact profile folder, and writes detailed and summary CSV reports.
    This script DOES NOT create archive folders or move/modify profile data.
    Run locally as Administrator on the file server that hosts the profile share.
    Uses LDAP/.NET DirectoryServices; ActiveDirectory module is not required.
.CSV FORMAT
    UserId
    1740.SamC
    381.KatG
.NOTES
    SMB and attached VHD/VHDX checks are performed on the current file server.
    RDS sessions must be checked manually on every relevant session host.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$CsvPath,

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
$DetailedCsv = Join-Path $LogRoot "FSLogix_Bulk_DryRun_Details_$Stamp.csv"
$SummaryCsv = Join-Path $LogRoot "FSLogix_Bulk_DryRun_Summary_$Stamp.csv"
$Transcript = Join-Path $LogRoot "FSLogix_Bulk_DryRun_$Stamp.log"
$transcriptStarted = $false

function Write-Status {
    param([string]$Message,[ValidateSet('INFO','PASS','WARN','FAIL')][string]$Level='INFO')
    $color = switch ($Level) {'PASS' {'Green'} 'WARN' {'Yellow'} 'FAIL' {'Red'} default {'Cyan'}}
    Write-Host "[$Level] $Message" -ForegroundColor $color
}
function Escape-LdapValue {
    param([string]$Value)
    $Value.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29').Replace([string][char]0,'\00')
}
function Get-FSLogixAdUser {
    param([string]$AccountName)
    $rootEntry=$null; $domainEntry=$null; $searcher=$null
    try {
        $rootEntry=New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
        $domainDn=[string]$rootEntry.Properties['defaultNamingContext'].Value
        if ([string]::IsNullOrWhiteSpace($domainDn)) {throw 'LDAP RootDSE returned no defaultNamingContext.'}
        $domainEntry=New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domainDn")
        $searcher=New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
        $searcher.Filter="(&(objectCategory=person)(objectClass=user)(sAMAccountName=$(Escape-LdapValue $AccountName)))"
        $searcher.SearchScope=[System.DirectoryServices.SearchScope]::Subtree
        $searcher.PageSize=500
        foreach($name in @('samaccountname','objectsid','useraccountcontrol','distinguishedname')) {$null=$searcher.PropertiesToLoad.Add($name)}
        $result=$searcher.FindOne()
        if($null -eq $result) {throw "AD user not found: $AccountName"}
        $p=$result.Properties
        if($p['objectsid'].Count -lt 1 -or $p['useraccountcontrol'].Count -lt 1) {throw 'LDAP result missing objectSid or userAccountControl.'}
        $sid=New-Object System.Security.Principal.SecurityIdentifier([byte[]]$p['objectsid'][0],0)
        $uac=[int]$p['useraccountcontrol'][0]
        [pscustomobject]@{
            SamAccountName=[string]$p['samaccountname'][0]
            SID=$sid.Value
            Enabled=-not [bool]($uac -band 2)
            DistinguishedName=[string]$p['distinguishedname'][0]
        }
    } finally {
        if($searcher){$searcher.Dispose()}
        if($domainEntry){$domainEntry.Dispose()}
        if($rootEntry){$rootEntry.Dispose()}
    }
}
function Get-Inventory {
    param([string]$Path)
    $files=@(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction Stop)
    $dirs=@(Get-ChildItem -LiteralPath $Path -Directory -Recurse -Force -ErrorAction Stop)
    $bytes=($files | Measure-Object -Property Length -Sum).Sum
    if($null -eq $bytes){$bytes=[long]0}
    [pscustomobject]@{Files=$files.Count;Folders=$dirs.Count;Bytes=[long]$bytes;GB=[math]::Round(([double]$bytes/1GB),3)}
}

try {
    if(-not (Test-Path -LiteralPath $LogRoot)){New-Item -Path $LogRoot -ItemType Directory -Force | Out-Null}
    Start-Transcript -Path $Transcript -Force | Out-Null
    $transcriptStarted=$true

    if(-not (Test-Path -LiteralPath $CsvPath -PathType Leaf)){throw "CSV file not found: $CsvPath"}
    $inputRows=@(Import-Csv -LiteralPath $CsvPath -ErrorAction Stop)
    if($inputRows.Count -eq 0){throw 'CSV contains no user rows.'}
    if(-not ($inputRows[0].PSObject.Properties.Name -contains 'UserId')){throw "CSV must contain a column named 'UserId'."}

    $userIds=New-Object System.Collections.Generic.List[string]
    $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach($row in $inputRows){
        $id=[string]$row.UserId
        if([string]::IsNullOrWhiteSpace($id)){throw 'CSV contains a blank UserId row.'}
        $id=$id.Trim()
        if(-not $seen.Add($id)){throw "Duplicate UserId in CSV: $id"}
        $userIds.Add($id)
    }

    $ProfileShare=Resolve-ProfileShare -Share $ProfileShare
    $server=Get-ShareHostName -Share $ProfileShare -Override $FileServer
    if($env:COMPUTERNAME -ine $server){throw "Run locally on $server. Current host: $env:COMPUTERNAME"}
    if(-not (Test-Path -LiteralPath $ProfileShare -PathType Container)){throw "Profile share inaccessible: $ProfileShare"}
    Write-Status "Input users: $($userIds.Count); share: $ProfileShare; host: $server" 'PASS'

    if(-not (Get-Command Get-SmbOpenFile -ErrorAction SilentlyContinue)){throw 'Get-SmbOpenFile is unavailable. Run locally on the file server with SMB management cmdlets installed.'}
    Write-Status 'Collecting current SMB open-file list and locally attached disk images.'
    $allHandles=@(Get-SmbOpenFile -ErrorAction Stop)
    $allImages=@(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_DiskImage -ErrorAction Stop)

    $archiveName='_InactiveArchive_{0}' -f (Get-Date -Format 'yyyyMMdd')
    $archiveRoot=Join-Path $ProfileShare $archiveName
    $results=New-Object System.Collections.Generic.List[object]

    foreach($id in $userIds){
        Write-Status "Checking $id"
        $r=[ordered]@{
            UserId=$id;SID='';AccountEnabled=$null;DistinguishedName='';ProfileFolder=''
            SourcePath='';ArchivePath='';SMBHandles=0;LocalAttachedImages=0
            PreFiles=$null;PreFolders=$null;PreSizeGB=$null
            Status='Blocked';Message=''
        }
        try{
            $ad=Get-FSLogixAdUser -AccountName $id
            if($ad.SamAccountName -ine $id){throw 'LDAP account name did not exactly match CSV UserId.'}
            $r.SID=$ad.SID;$r.AccountEnabled=$ad.Enabled;$r.DistinguishedName=$ad.DistinguishedName
            if($ad.Enabled){throw 'Account is enabled; disable/offboard through the approved process before archival.'}

            $folder=Get-ProfileFolderName -Sid $ad.SID -UserName $ad.SamAccountName -Format $FolderNameFormat
            $source=Join-Path $ProfileShare $folder
            $destination=Join-Path (Join-Path $ProfileShare $archiveName) $folder
            $r.ProfileFolder=$folder;$r.SourcePath=$source;$r.ArchivePath=$destination

            if(-not (Test-Path -LiteralPath $source -PathType Container)){
                $similar=@(Get-ChildItem -LiteralPath $ProfileShare -Directory -Force |
                    Where-Object {$_.Name -like "*$($ad.SID)*" -or $_.Name -like "*$($ad.SamAccountName)*"})
                $hint=if($similar.Count){' Similar folders: '+($similar.Name -join '; ')}else{' No similar folders found.'}
                throw "Exact profile folder '$folder' not found.$hint"
            }
            $exact=@(Get-ChildItem -LiteralPath $ProfileShare -Directory -Force | Where-Object {$_.Name -ceq $folder})
            if($exact.Count -ne 1){throw "Expected exactly one exact profile folder; found $($exact.Count)."}

            $handles=@($allHandles | Where-Object {([string]$_.Path).IndexOf($folder,[StringComparison]::OrdinalIgnoreCase) -ge 0})
            $r.SMBHandles=$handles.Count
            if($handles.Count){throw "Found $($handles.Count) SMB open handle(s). Resolve normally; no handles will be closed."}

            $images=@($allImages | Where-Object {$_.Attached -eq $true -and ([string]$_.ImagePath).IndexOf($folder,[StringComparison]::OrdinalIgnoreCase) -ge 0})
            $r.LocalAttachedImages=$images.Count
            if($images.Count){throw "Found $($images.Count) locally attached VHD/VHDX image(s)."}

            if(Test-Path -LiteralPath $destination){throw "Archive destination already exists: $destination"}
            $inventory=Get-Inventory -Path $source
            $r.PreFiles=$inventory.Files;$r.PreFolders=$inventory.Folders;$r.PreSizeGB=$inventory.GB
            $r.Status='Ready'
            $r.Message='All automated prechecks passed. Manual RDS session validation remains required.'
            Write-Status "$id READY - $($inventory.Files) files, $($inventory.Folders) folders, $($inventory.GB) GB" 'PASS'
        }catch{
            $r.Status='Blocked';$r.Message=$_.Exception.Message
            Write-Status "$id BLOCKED - $($r.Message)" 'FAIL'
        }
        $results.Add([pscustomobject]$r)
    }

    $results | Export-Csv -LiteralPath $DetailedCsv -NoTypeInformation -Encoding UTF8
    $ready=@($results | Where-Object Status -eq 'Ready')
    $blocked=@($results | Where-Object Status -eq 'Blocked')
    [pscustomobject]@{
        Timestamp=Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Server=$server;ProfileShare=$ProfileShare;InputCount=$userIds.Count
        ReadyCount=$ready.Count;BlockedCount=$blocked.Count
        OverallStatus=if($blocked.Count -eq 0){'ALL_READY'}else{'BATCH_BLOCKED'}
        DetailedReport=$DetailedCsv
    } | Export-Csv -LiteralPath $SummaryCsv -NoTypeInformation -Encoding UTF8

    Write-Host "`n========== BULK DRY-RUN SUMMARY ==========" -ForegroundColor Yellow
    Write-Host "Total users : $($userIds.Count)"
    Write-Host "Ready       : $($ready.Count)" -ForegroundColor Green
    Write-Host "Blocked     : $($blocked.Count)" -ForegroundColor Red
    Write-Host "Details     : $DetailedCsv"
    Write-Host "Summary     : $SummaryCsv"
    Write-Host "Transcript  : $Transcript"
    if($blocked.Count -eq 0){Write-Status 'DRY RUN RESULT: ALL USERS READY FOR MANUAL RDS CHECK AND APPROVED EXECUTION.' 'PASS'}
    else{Write-Status 'DRY RUN RESULT: BATCH NOT READY. Resolve every blocked user and rerun the dry run.' 'FAIL'}
    Write-Status 'Reminder: check quser on every relevant RDS session host, including disconnected sessions.' 'WARN'
}
catch{
    Write-Status $_.Exception.Message 'FAIL'
    throw
}
finally{
    if($transcriptStarted){try{Stop-Transcript | Out-Null}catch{}}
}
