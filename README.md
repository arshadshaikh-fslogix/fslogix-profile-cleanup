# FSLogix Profile Cleanup

Safely archive the FSLogix profile folders of **disabled** Active Directory users. The script never deletes anything: it moves the profile into a dated `_InactiveArchive_yyyyMMdd` folder on the same share, so it can be restored (or purged later, on your own schedule).

- Dry run by default; `-Execute` is required to move anything
- Refuses to touch enabled accounts, mounted VHD(X) files, or profiles with open SMB handles
- Supports several users and pipeline input
- Verifies file count and size after the move
- Writes a transcript log and a CSV summary for every run

## Requirements

| | |
|---|---|
| Run on | The file server hosting the FSLogix share, in an elevated PowerShell |
| PowerShell | Windows PowerShell 5.1+ |
| Modules | `ActiveDirectory` (RSAT), `SmbShare` |
| Rights | Read on AD; modify on the profile share |

## Policy

| Stage | Rule |
|---|---|
| Trigger | Manual only |
| Identification | AD username resolved to SID; the exact `Username_SID` folder is matched, never the username alone |
| Account | Must be disabled in AD |
| Session | User fully signed out (check every session host with `quser`) |
| VHD | No attached profile VHD/VHDX |
| SMB | No open file handles |
| Action | Move to `_InactiveArchive_yyyyMMdd`; **no deletion** |
| Logging | Every action and result is logged |

The script stops if it finds an active VHD or SMB handle. It never force-detaches a profile or closes a handle.

### Important limitations

- The mounted-VHD check only sees the machine the script runs on. It does **not** inspect other session hosts, so confirm the user is signed out everywhere (`quser /server:<host>`) before executing.
- The SMB check must run on the file server that hosts the share, with sufficient permissions.
- If a check cannot run, treat validation as failed. The script does this: any error skips the user.
- Validate one profile end to end in a test environment before using it in production.

Expected FSLogix settings (naming is `Username_SID` when FlipFlop is on; the script also accepts `SID_Username`):

```
Enabled                      : 1
VHDLocations                 : \\<fileserver>\<share>
FlipFlopProfileDirectoryName : 1
```

## Quick start

```powershell
# 1. Dry run (changes nothing)
.\Invoke-FSLogixArchive.ps1 -UserId "1740.SamC"

# 2. Review the log, then archive for real
.\Invoke-FSLogixArchive.ps1 -UserId "1740.SamC" -Execute

# Bulk, explicit share
Get-Content .\leavers.txt | .\Invoke-FSLogixArchive.ps1 -ProfileRoot \\fs01\FSLogix_Profiles -Execute
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `-UserId` | required | sAMAccountName(s); pipeline supported |
| `-ProfileRoot` | `VHDLocations` from `HKLM:\SOFTWARE\FSLogix\Profiles` | Profile share root |
| `-ArchiveFolderPrefix` | `_InactiveArchive` | Archive folder is `<prefix>_yyyyMMdd` under the root |
| `-LogPath` | `C:\Temp\FSLogixCleanupLogs` | Transcript and CSV output |
| `-Execute` | off | Actually move the profile |

## Procedure (SOP)

The full, printable SOP is in [docs/SOP.md](docs/SOP.md) and [docs/Invoke-FSLogixArchive_SOP_v2.docx](docs/Invoke-FSLogixArchive_SOP_v2.docx). Summary:

### 1. Pre-cleanup validation (optional manual checks)

The script runs these itself; they are useful for investigating a skipped user.

```powershell
# FSLogix configuration
Get-ItemProperty "HKLM:\SOFTWARE\FSLogix\Profiles" |
    Select-Object Enabled, VHDLocations, FlipFlopProfileDirectoryName

# Account must be disabled
Get-ADUser 1740.SamC -Properties Enabled, SID | Format-List SamAccountName, Enabled, SID

# Active sessions
quser

# Open SMB handles on the profile
Get-SmbOpenFile | Where-Object { $_.Path -like "*1740.SamC*" } |
    Format-Table ClientUserName, ClientComputerName, Path -AutoSize

# Mounted VHD(X)
Get-CimInstance -Namespace "root/Microsoft/Windows/Storage" -ClassName MSFT_DiskImage |
    Where-Object { $_.ImagePath -like "*1740.SamC*" } | Format-Table ImagePath, Attached -AutoSize
```

> A dry run against an **enabled** account stops by design. Disable the account first.

### 2. Dry run

Run without `-Execute` and review the output and the log in `C:\Temp\FSLogixCleanupLogs`.

### 3. Execute

Only after every check passes, re-run with `-Execute`.

### 4. Post-cleanup validation

```powershell
Get-ChildItem "\\<server>\FSLogix_Profiles"
```

Confirm:

1. The `_InactiveArchive_yyyyMMdd` folder exists.
2. The original profile folder no longer exists at the share root.
3. The archived folder contains the complete original profile.
4. File count and size match (the script checks this and reports a mismatch as `Failed`).
5. The transcript log and CSV show `Archived`.

## Bulk archival

`Invoke-FSLogixBulkArchive.ps1` archives many users from a CSV with an all-or-nothing gate: if any user fails a pre-check, nothing is moved. Execution requires typing `ARCHIVE`; each move is re-checked and verified; a failure stops the run without rolling back. See [docs/BULK_SOP.md](docs/BULK_SOP.md) ([Word](docs/Invoke-FSLogixBulkArchive_SOP.docx)) and [examples/users.sample.csv](examples/users.sample.csv).

```powershell
# Dry run
.\Invoke-FSLogixBulkArchive.ps1 -CsvPath C:\Temp\users.csv

# Execute (prompts for ARCHIVE)
.\Invoke-FSLogixBulkArchive.ps1 -CsvPath C:\Temp\users.csv -Execute

# From a management machine
.\Invoke-FSLogixBulkArchive.ps1 -CsvPath .\users.csv -FileServer fs01 -ProfileRoot \\fs01\FSLogix_Profiles
```

CSV columns: `UserId` (required) and `ApprovedForArchive` (optional per-user approval; every row must be `Yes`; add `-RequireApproval` to make it mandatory).

## Servers without the Active Directory module (LDAP variant)

The `ldap/` folder holds four scripts for file servers where the ActiveDirectory module (RSAT) is not installed. They resolve users through LDAP (`System.DirectoryServices`) and add a manual RDS-session gate, `-WhatIf` rehearsal and a typed authorisation before any move. The server must be domain-joined; run them locally on the file server that hosts the share.

| Script | Use |
|---|---|
| `ldap/Invoke-FSLogixArchive-DryRun.ps1` | Read-only pre-checks for one user |
| `ldap/Invoke-FSLogixArchive-DryRun-Bulk.ps1` | Read-only pre-checks for a CSV of users |
| `ldap/Invoke-FSLogixArchive-Execute.ps1` | Archive one user (`-WhatIf` supported) |
| `ldap/Invoke-FSLogixArchive-Execute-Bulk.ps1` | Archive a CSV batch (`-WhatIf`, `-RdsSessionsValidated`) |

```powershell
.\ldap\Invoke-FSLogixArchive-DryRun.ps1 -UserId jane.doe -ProfileShare \\fs01\FSLogix_Profiles
.\ldap\Invoke-FSLogixArchive-Execute.ps1 -UserId jane.doe -ProfileShare \\fs01\FSLogix_Profiles -WhatIf
.\ldap\Invoke-FSLogixArchive-Execute.ps1 -UserId jane.doe -ProfileShare \\fs01\FSLogix_Profiles
```

Shared parameters: `-ProfileShare` (default: `VHDLocations` from the registry), `-FileServer` (alias or DFS paths), `-FolderNameFormat` (`SID_UserId` default, or `UserId_SID`), `-LogRoot`. Full procedure: [docs/LDAP_SOP.md](docs/LDAP_SOP.md) ([Word](docs/Invoke-FSLogixArchive_LDAP_SOP.docx)).

Differences from the AD-module scripts: the LDAP execute-bulk script archives the users that pass and skips the rest, whereas `Invoke-FSLogixBulkArchive.ps1` aborts the whole batch if any user fails.
## Example output

```
===== FSLogix Archival Started (EXECUTE) =====
--- 1740.SamC ---
SID: S-1-5-21-...-1122 | Enabled: False
Profile identified: \\FS01\Fslogix_profiles\1740.SamC_S-1-5-21-...-1122
VHD/VHDX check passed.
SMB handle check passed.
ARCHIVED: \\FS01\Fslogix_profiles\_InactiveArchive_20261122\1740.SamC_S-1-5-21-...-1122 (1234 files, 512.3 MB verified)
```

## Result statuses

| Status | Meaning |
|---|---|
| `DryRun` | All checks passed, nothing moved |
| `Archived` | Moved and verified |
| `Skipped` | A safety check failed; nothing was touched (see `Reason`) |
| `Failed` | Move was attempted but verification failed; inspect source and destination manually |

## Rollback

Move the folder back from `_InactiveArchive_yyyyMMdd` to the share root with its original name (`<sam>_<SID>`).

## Contributing

Issues and pull requests welcome. Please test against a lab share first and never commit real usernames, SIDs or server names.

## License

MIT, see [LICENSE](LICENSE).
