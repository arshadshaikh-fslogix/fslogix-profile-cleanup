# SOP: FSLogix Profile Archival for Offboarded Users

| | |
|---|---|
| **Script** | `Invoke-FSLogixArchive.ps1` |
| **Version** | 2.0 |
| **Trigger** | Manual, per offboarding request |
| **Risk** | Low: profiles are moved, never deleted |

## 1. Purpose

Reclaim a clean, auditable FSLogix profile share by moving the profile folders of offboarded (disabled) users into a dated archive folder, without deleting any data.

## 2. Scope

Applies to FSLogix profile containers stored on a Windows file share using `Username_SID` folder naming (`FlipFlopProfileDirectoryName = 1`). It does not cover Office 365 containers, profile deletion, or account disabling.

## 3. Roles

| Role | Responsibility |
|---|---|
| Operator | Runs the checks and the script, records the result |
| Approver | Confirms the user is offboarded and the account is disabled |

## 4. Prerequisites

- The AD account is **disabled** through the approved offboarding process
- The user is signed out of every session host
- Elevated PowerShell on the **file server** hosting the share
- `ActiveDirectory` (RSAT) and `SmbShare` modules available
- Script saved locally, for example `C:\Temp\Invoke-FSLogixArchive.ps1`

## 5. Procedure

### Step 1. Verify FSLogix configuration

```powershell
Get-ItemProperty "HKLM:\SOFTWARE\FSLogix\Profiles" |
    Select-Object Enabled, VHDLocations, FlipFlopProfileDirectoryName
```

Expected: `Enabled = 1`, `VHDLocations` = your profile share, `FlipFlopProfileDirectoryName = 1`.

### Step 2. Pre-cleanup checks

Replace `<user>` with the sAMAccountName. The script repeats checks 1, 4 and 5, but running them first makes any skip easy to explain.

| # | Check | Command | Expected |
|---|---|---|---|
| 1 | Account disabled | `Get-ADUser <user> -Properties Enabled,SID \| Format-List SamAccountName,Enabled,SID` | `Enabled : False` |
| 2 | No sessions | `quser /server:<host>` (every session host) | No entry for the user |
| 3 | No open SMB handles | `Get-SmbOpenFile \| Where-Object { $_.Path -like "*<user>*" }` | No output |
| 4 | No mounted VHD | `Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_DiskImage \| Where-Object { $_.ImagePath -like "*<user>*" }` | No attached image |

> If any check fails or cannot run, **stop**. Do not assume the profile is safe.

### Step 3. Dry run

```powershell
.\Invoke-FSLogixArchive.ps1 -UserId "<user>"
```

Review the console output and the log in `C:\Temp\FSLogixCleanupLogs`. Confirm the source and destination paths are the intended profile. The result must be `DryRun`.

### Step 4. Execute

Only after the dry run passes:

```powershell
.\Invoke-FSLogixArchive.ps1 -UserId "<user>" -Execute
```

The profile is moved to `<ProfileRoot>\_InactiveArchive_yyyyMMdd\<user>_<SID>`.

### Step 5. Post-cleanup validation

```powershell
Get-ChildItem "\\<fileserver>\<share>"
```

Confirm:

1. The `_InactiveArchive_yyyyMMdd` folder exists.
2. The original profile folder is gone from the share root.
3. The archived folder contains the complete profile.
4. File count and size match (the script verifies this; a mismatch is reported as `Failed`).
5. The log and CSV show `Archived`.

### Step 6. Record

Attach the log and CSV to the offboarding ticket.

## 6. Results

| Status | Meaning | Action |
|---|---|---|
| `DryRun` | All checks passed, nothing moved | Proceed to Step 4 |
| `Archived` | Moved and verified | Complete Step 5 and 6 |
| `Skipped` | A safety check failed, nothing touched | Fix the cause in `Reason`, re-run |
| `Failed` | Move attempted, verification failed | Escalate; inspect source and destination manually |

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "AD account is still ENABLED" | Offboarding not completed | Disable the account, then re-run |
| "open SMB handle(s)" | Active or stuck session | Confirm sign-out on all hosts; wait or log the user off, then re-run. The script never closes handles |
| "VHD/VHDX is currently attached" | Profile still mounted | Same as above |
| "No profile folder named ..." | Wrong username, different naming, or profile never created | Check the share manually |
| "Destination already exists" | Already archived today | Inspect the archive folder |

## 8. Rollback

Move the folder from `_InactiveArchive_yyyyMMdd` back to the share root, keeping its original name (`<user>_<SID>`).

## 9. Notes

- The script never deletes data. Purging old archives is a separate, approved activity.
- The mounted-VHD check covers only the server it runs on; sign-out on other hosts must be confirmed by `quser`.
- Validate one profile end to end in a test environment before first production use.
