
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$UserId,

    # UNC path of the FSLogix profile share. Defaults to VHDLocations from the FSLogix registry key.
    [string]$ProfileShare,

    # File server hosting the share, when it cannot be read from the UNC path (alias or DFS).
    [string]$FileServer,

    [ValidateSet('SID_UserId', 'UserId_SID')]
    [string]$FolderNameFormat = 'SID_UserId',

    [string]$LogRoot = 'C:\Temp\FSLogixCleanupLogs'
)

$ErrorActionPreference = "Stop"

# ============================================================
# FSLOGIX PROFILE ARCHIVAL - FINAL PRODUCTION DRY RUN
#
# Run locally on the file server that hosts the profile share.
# Uses LDAP (no ActiveDirectory module required).
#
# Naming convention: -FolderNameFormat SID_UserId (default) or UserId_SID
#
# IMPORTANT:
# DRY RUN ONLY.
# No move, rename, delete or profile modification.
# ============================================================

# ---------------- CONFIGURATION ----------------

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

$LogFile = Join-Path $LogRoot "FSLogix_DryRun_${UserId}_${Timestamp}.log"
$CheckReport = Join-Path $LogRoot "FSLogix_Checks_${UserId}_${Timestamp}.csv"
$SummaryReport = Join-Path $LogRoot "FSLogix_Summary_${UserId}_${Timestamp}.csv"

# ---------------- INITIALIZE ----------------

New-Item -Path $LogRoot -ItemType Directory -Force | Out-Null

$Checks = @()
$OverallStatus = "PASS"
$TranscriptStarted = $false

$ProfileRoot = $null
$ProfileFolder = $null
$ExpectedFolder = $null
$UserSID = $null
$ActualUserId = $UserId
$AccountEnabled = $null
$DistinguishedName = $null

$FileCount = 0
$FolderCount = 0
$TotalBytes = [long]0
$SizeGB = 0

$SMBHandleCount = -1
$MountedImageCount = -1

# ---------------- CHECK FUNCTION ----------------

function Add-Check {

    param(
        [string]$Check,
        [string]$Status,
        [string]$Details
    )

    $script:Checks += [PSCustomObject]@{
        Check   = $Check
        Status  = $Status
        Details = $Details
    }

    if ($Status -eq "FAIL") {
        $script:OverallStatus = "FAIL"
        $Color = "Red"
    }
    elseif ($Status -eq "PASS") {
        $Color = "Green"
    }
    else {
        $Color = "Yellow"
    }

    Write-Host "$Status : $Check" -ForegroundColor $Color
    Write-Host "Details: $Details"
}

# ---------------- LDAP ESCAPE FUNCTION ----------------

function Escape-LdapFilter {

    param(
        [string]$Value
    )

    $Escaped = $Value.Replace('\','\5c').
        Replace('*','\2a').
        Replace('(','\28').
        Replace(')','\29').
        Replace([string][char]0,'\00')

    return $Escaped
}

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
# ---------------- MAIN EXECUTION ----------------

try {

    Start-Transcript -Path $LogFile -Force | Out-Null
    $TranscriptStarted = $true

    Write-Host "`n================================================"
    Write-Host " FSLOGIX PROFILE ARCHIVAL - DRY RUN"
    Write-Host "================================================" -ForegroundColor Cyan

    Write-Host "User ID: $UserId"
    Write-Host "Execution Mode: DRY RUN ONLY"

    # ========================================================
    # STEP 1 - SELECT PROFILE SHARE
    # ========================================================

    $ProfileRoot = Resolve-ProfileShare -Share $ProfileShare
    $ShareHost = Get-ShareHostName -Share $ProfileRoot -Override $FileServer

    Write-Host "`nProfile Root: $ProfileRoot" -ForegroundColor Cyan

    if ($env:COMPUTERNAME -ine $ShareHost) {
        throw "Run locally on $ShareHost. Current host: $env:COMPUTERNAME. SMB and VHD checks are only valid on the file server."
    }

    # ========================================================
    # STEP 2 - SHARE ACCESSIBILITY
    # ========================================================

    if ([string]::IsNullOrWhiteSpace($ProfileRoot)) {
        throw "Profile root is empty."
    }

    if (Test-Path -LiteralPath $ProfileRoot) {

        Add-Check "Profile share accessibility" "PASS" $ProfileRoot

    }
    else {

        Add-Check "Profile share accessibility" "FAIL" $ProfileRoot

        throw "Selected FSLogix share is inaccessible."
    }

    # ========================================================
    # STEP 3 - LDAP USER LOOKUP
    # No ActiveDirectory module required.
    # ========================================================

    Write-Host "`nPerforming LDAP lookup..." -ForegroundColor Cyan

    $RootDSE = $null
    $SearchRoot = $null
    $Searcher = $null
    $SearchResults = $null

    try {

        $RootDSE = [ADSI]"LDAP://RootDSE"

        $DomainDN = [string]$RootDSE.defaultNamingContext

        if ([string]::IsNullOrWhiteSpace($DomainDN)) {
            throw "Unable to retrieve AD naming context."
        }

        Write-Host "AD Domain: $DomainDN"

        $SearchRoot = [ADSI]"LDAP://$DomainDN"

        $Searcher = New-Object System.DirectoryServices.DirectorySearcher

        $Searcher.SearchRoot = $SearchRoot
        $Searcher.SearchScope = "Subtree"

        $EscapedUserId = Escape-LdapFilter $UserId

        $Searcher.Filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$EscapedUserId))"

        @(
            "samaccountname"
            "objectsid"
            "useraccountcontrol"
            "distinguishedname"
        ) | ForEach-Object {
            $null = $Searcher.PropertiesToLoad.Add($_)
        }

        $SearchResults = $Searcher.FindAll()

        if ($SearchResults.Count -ne 1) {
            throw "Expected exactly one AD user. Found $($SearchResults.Count)."
        }

        $Properties = $SearchResults[0].Properties

        $SIDBytes = [byte[]]$Properties["objectsid"][0]

        $SIDObject = New-Object System.Security.Principal.SecurityIdentifier(
            $SIDBytes, 0
        )

        $UserSID = $SIDObject.Value

        $UAC = [int]$Properties["useraccountcontrol"][0]

        $AccountEnabled = -not [bool]($UAC -band 2)

        $ActualUserId = [string]$Properties["samaccountname"][0]

        $DistinguishedName = [string]$Properties["distinguishedname"][0]

    }
    finally {

        # Dispose the collection, not individual SearchResult objects.

        if ($null -ne $SearchResults) {
            $SearchResults.Dispose()
        }

        if ($null -ne $Searcher) {
            $Searcher.Dispose()
        }

        if ($null -ne $SearchRoot) {
            $SearchRoot.Dispose()
        }

        if ($null -ne $RootDSE) {
            $RootDSE.Dispose()
        }
    }

    Add-Check "LDAP user lookup" "PASS" "$ActualUserId / $UserSID"

    Write-Host "`nUser ID: $ActualUserId"
    Write-Host "SID: $UserSID"
    Write-Host "Account Enabled: $AccountEnabled"
    Write-Host "Distinguished Name: $DistinguishedName"

    # ========================================================
    # STEP 4 - AD ACCOUNT STATUS
    # ========================================================

    if ($AccountEnabled) {

        Add-Check "AD account disabled" "FAIL" "Account is enabled."

    }
    else {

        Add-Check "AD account disabled" "PASS" "Account is disabled."

    }

    # ========================================================
    # STEP 5 - PROFILE FOLDER IDENTIFICATION
    # Convention is set by -FolderNameFormat (default SID_UserId)
    # ========================================================

    $ExpectedFolder = Get-ProfileFolderName -Sid $UserSID -UserName $ActualUserId -Format $FolderNameFormat

    Write-Host "`nExpected FSLogix folder:" -ForegroundColor Cyan
    Write-Host $ExpectedFolder

    $ProfileMatches = @(
        Get-ChildItem -LiteralPath $ProfileRoot -Directory -ErrorAction Stop |
        Where-Object {
            $_.Name -ieq $ExpectedFolder
        }
    )

    if ($ProfileMatches.Count -ne 1) {

        Add-Check "Profile folder validation" "FAIL" `
            "Expected exactly one folder. Found $($ProfileMatches.Count)."

        throw "Profile folder validation failed."

    }

    $ProfileFolder = $ProfileMatches[0].FullName

    Add-Check "Profile folder validation" "PASS" $ProfileFolder

    # ========================================================
    # STEP 6 - SMB OPEN HANDLE CHECK
    # Run locally on the selected file server.
    # ========================================================

    Write-Host "`nChecking SMB open handles..." -ForegroundColor Cyan

    try {

        $OpenHandles = @(
            Get-SmbOpenFile -ErrorAction Stop |
            Where-Object {
                $_.Path -like "*$ExpectedFolder*"
            }
        )

        $SMBHandleCount = $OpenHandles.Count

        if ($SMBHandleCount -gt 0) {

            $OpenHandles |
                Select-Object ClientUserName,ClientComputerName,Path |
                Format-Table -AutoSize

            Add-Check "SMB open handles" "FAIL" `
                "$SMBHandleCount matching open handles found."

        }
        else {

            Add-Check "SMB open handles" "PASS" `
                "No matching SMB open handles found."

        }

    }
    catch {

        Add-Check "SMB open handles" "FAIL" $_.Exception.Message

    }

    # ========================================================
    # STEP 7 - MOUNTED VHD/VHDX CHECK
    # Local attachments only.
    # ========================================================

    Write-Host "`nChecking mounted VHD/VHDX images..." -ForegroundColor Cyan

    try {

        $MountedImages = @(
            Get-CimInstance `
                -Namespace "root/Microsoft/Windows/Storage" `
                -ClassName MSFT_DiskImage `
                -ErrorAction Stop |
            Where-Object {
                $_.ImagePath -like "*$ExpectedFolder*" -and
                $_.Attached -eq $true
            }
        )

        $MountedImageCount = $MountedImages.Count

        if ($MountedImageCount -gt 0) {

            $MountedImages |
                Select-Object ImagePath,Attached |
                Format-Table -AutoSize

            Add-Check "Mounted VHD/VHDX" "FAIL" `
                "$MountedImageCount matching attached images found."

        }
        else {

            Add-Check "Mounted VHD/VHDX" "PASS" `
                "No matching locally mounted images found."

        }

    }
    catch {

        Add-Check "Mounted VHD/VHDX" "FAIL" $_.Exception.Message

    }

    # ========================================================
    # STEP 8 - PROFILE INVENTORY
    # Read-only recursive inventory.
    # ========================================================

    Write-Host "`nCalculating profile size and inventory..." -ForegroundColor Yellow

    Write-Host "This may take time for large profiles."

    try {

        Get-ChildItem -LiteralPath $ProfileFolder `
            -Recurse -Force -ErrorAction Stop |
        ForEach-Object {

            if ($_.PSIsContainer) {

                $FolderCount++

            }
            else {

                $FileCount++

                $TotalBytes += [long]$_.Length

            }

        }

        $SizeGB = [math]::Round($TotalBytes / 1GB, 2)

        Add-Check "Profile inventory" "PASS" `
            "Files: $FileCount | Folders: $FolderCount | Size: $SizeGB GB"

    }
    catch {

        Add-Check "Profile inventory" "FAIL" $_.Exception.Message

        throw "Profile inventory incomplete. No archival recommended."

    }

    # ========================================================
    # STEP 9 - ARCHIVE DESTINATION VALIDATION
    # Does not create folders during dry run.
    # ========================================================

    $ArchiveFolderName = "_InactiveArchive_$(Get-Date -Format yyyyMMdd)"

    $ArchiveRoot = Join-Path $ProfileRoot $ArchiveFolderName

    $ArchiveTarget = Join-Path $ArchiveRoot $ExpectedFolder

    if (Test-Path -LiteralPath $ArchiveRoot) {

        if (Test-Path -LiteralPath $ArchiveTarget) {

            Add-Check "Archive destination" "FAIL" `
                "Target already exists: $ArchiveTarget"

        }
        else {

            Add-Check "Archive destination" "PASS" `
                "Archive root exists and target is available."

        }

    }
    else {

        Add-Check "Archive destination" "INFO" `
            "Archive root does not exist. Creation would be required during approved execution."

    }

    # ========================================================
    # STEP 10 - REMOTE SESSION VALIDATION
    # Manual check required on all relevant session hosts.
    # ========================================================

    Write-Host "`nIMPORTANT: Validate sessions on all relevant RDS hosts." -ForegroundColor Yellow

    Write-Host "Run quser on each session host."
    Write-Host "Check both Active and Disconnected sessions."

    Add-Check "Remote RDS session validation" "INFO" `
        "Manual verification required on all relevant session hosts."

    # ========================================================
    # STEP 11 - FINAL SUMMARY
    # ========================================================

    Write-Host "`n================================================"
    Write-Host " FSLOGIX DRY RUN SUMMARY"
    Write-Host "================================================" -ForegroundColor Cyan

    $Checks | Format-Table Check,Status,Details -Wrap -AutoSize

    if ($OverallStatus -eq "FAIL") {

        Write-Host "`nDRY RUN RESULT: FAILED" -ForegroundColor Red

        Write-Host "Resolve all failed checks before archival."

    }
    else {

        Write-Host "`nDRY RUN RESULT: PRECHECKS PASSED" -ForegroundColor Green

        Write-Host "Manual RDS session validation is still required."

    }

}
catch {

    $OverallStatus = "FAIL"

    Write-Host "`nDRY RUN STOPPED: $($_.Exception.Message)" -ForegroundColor Red

}
finally {

    # ========================================================
    # STEP 12 - EXPORT REPORTS
    # ========================================================

    if ($Checks.Count -gt 0) {

        $Checks | Export-Csv `
            -LiteralPath $CheckReport `
            -NoTypeInformation -Force

    }

    $Summary = [PSCustomObject]@{

        Timestamp          = Get-Date
        ServerShare        = $ProfileRoot
        UserId             = $ActualUserId
        SID                = $UserSID
        AccountEnabled     = $AccountEnabled
        ProfileFolder      = $ProfileFolder
        FileCount          = $FileCount
        FolderCount        = $FolderCount
        SizeGB             = $SizeGB
        SMBOpenHandles     = $SMBHandleCount
        MountedVHD         = $MountedImageCount
        ArchiveDestination = $ArchiveTarget
        OverallStatus      = $OverallStatus
        ManualSessionCheck = "Required"

    }

    $Summary | Export-Csv `
        -LiteralPath $SummaryReport `
        -NoTypeInformation -Force

    if ($TranscriptStarted) {

        Stop-Transcript | Out-Null

    }

}

Write-Host "`n============================================"
Write-Host " REPORT LOCATION"
Write-Host "============================================"

Write-Host "Detailed Checks: $CheckReport"
Write-Host "Summary Report:  $SummaryReport"
Write-Host "Transcript Log:  $LogFile"

Write-Host "`nFINAL STATUS: $OverallStatus" -ForegroundColor $(
    if ($OverallStatus -eq "PASS") { "Green" } else { "Red" }
)

Write-Host "`nDRY RUN ONLY. NO PROFILE DATA WAS MODIFIED." -ForegroundColor Cyan
