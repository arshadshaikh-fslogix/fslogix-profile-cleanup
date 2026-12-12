# SOP: FSLogix Profile Archival Without the Active Directory Module (LDAP)

| | |
|---|---|
| **Scripts** | `ldap/Invoke-FSLogixArchive-DryRun.ps1`, `-Execute.ps1`, `-DryRun-Bulk.ps1`, `-Execute-Bulk.ps1` |
| **Trigger** | Manual, per approved clean-up request |
| **Risk** | Low: profiles are moved to a dated archive folder, never deleted |

## 1. Purpose

Archive the FSLogix profile folders of users whose AD account is **disabled**, on a file server where the ActiveDirectory PowerShell module (RSAT) is not installed. The scripts resolve users through LDAP (`System.DirectoryServices`) instead. The work is split into a read-only **Dry Run** and a controlled **Execute** step, so every move is validated, reviewed and explicitly authorised.

## 2. Scope

| In scope | Out of scope |
|---|---|
| Profile folders on the share the script is pointed at | Enabled accounts (the scripts refuse them) |
| Users already disabled in AD | Permanent deletion of archived profiles |
| `SID_UserId` and `UserId_SID` folder naming | Other shares or file servers |

## 3. Prerequisites

| Requirement | Detail |
|---|---|
| Access | Logon to the file server that hosts the share, with Full Control on the share |
| PowerShell | Windows PowerShell 5.1+, **Run as administrator**. No AD module needed; the server must be domain-joined and able to reach a domain controller |
| SMB cmdlets | `Get-SmbOpenFile` available (SmbShare module, present on file servers) |
| Approval | Change or request approval, including the list of user IDs |
| RDS access | Ability to run `quser` on every session host the user could have used |

## 4. Scripts

| Script | Purpose | Changes data? |
|---|---|---|
| `Invoke-FSLogixArchive-DryRun.ps1` | Pre-checks for one user; PASS / INFO / FAIL summary, CSV reports, transcript | No |
| `Invoke-FSLogixArchive-DryRun-Bulk.ps1` | Pre-checks for every user in a CSV, with inventory | No |
| `Invoke-FSLogixArchive-Execute.ps1` | Repeats the checks, asks for confirmation, moves one profile, verifies. Supports `-WhatIf` | Yes |
| `Invoke-FSLogixArchive-Execute-Bulk.ps1` | Same for a CSV batch, per-user isolation, one batch authorisation. Supports `-WhatIf` | Yes |

Common parameters:

| Parameter | Default | Meaning |
|---|---|---|
| `-ProfileShare` | `VHDLocations` from `HKLM:\SOFTWARE\FSLogix\Profiles` | UNC path of the profile share |
| `-FileServer` | host in the UNC path | Only needed for aliases or DFS paths; the script must run on this host |
| `-FolderNameFormat` | `SID_UserId` | `SID_UserId` or `UserId_SID`, matching `FlipFlopProfileDirectoryName` |
| `-LogRoot` | `C:\Temp\FSLogixCleanupLogs` | Transcripts and CSV reports |

Archive location: `<ProfileShare>\_InactiveArchive_yyyyMMdd\<profile folder>`.

## 5. Process overview

| Step | Action | Result |
|---|---|---|
| 1 | Confirm or disable the account in AD | Account disabled |
| 2 | Run the Dry Run script | Pre-checks PASS, reports generated |
| 3 | Review the transcript and CSV reports | Go / no-go decision |
| 4 | Manually verify no RDS sessions (`quser`) on all session hosts | No Active or Disconnected sessions |
| 5 | Run Execute with `-WhatIf` | Rehearsal confirms source and destination |
| 6 | Run Execute live and authorise the move | Profile archived and verified |
| 7 | Verify the archive on the file server | Archive present, source removed |

## 6. Procedure: single user

### Step 1. Disable the account

In Active Directory Users and Computers, right-click the user and choose **Disable Account**. The scripts stop if the account is still enabled.

### Step 2. Dry run

On the file server, in an elevated PowerShell:

```powershell
cd C:\Temp
.\Invoke-FSLogixArchive-DryRun.ps1 -UserId "jane.doe" -ProfileShare "\\fs01\FSLogix_Profiles"
```

| Check | Confirms | Expected |
|---|---|---|
| Profile share accessibility | Share reachable from this server | PASS |
| LDAP user lookup | Exactly one AD user; SID retrieved | PASS |
| AD account disabled | `Enabled = False` | PASS |
| Profile folder validation | The exact profile folder exists | PASS |
| SMB open handles | No client has the profile open | PASS |
| Mounted VHD/VHDX | Profile disk not mounted on this server | PASS |
| Profile inventory | File count, folder count, size | PASS |
| Archive destination | Archive root exists or will be created | INFO |
| Remote RDS session validation | Manual check, Step 4 | INFO |

### Step 3. Review the output

Files in `C:\Temp\FSLogixCleanupLogs`:

- `FSLogix_DryRun_<user>_<timestamp>.log`: full transcript
- `FSLogix_Summary_<user>_<timestamp>.csv`: one-line summary
- `FSLogix_Checks_<user>_<timestamp>.csv`: detailed check results

> **Proceed only if** every check is PASS, the folder and size match what you expect, and the overall status is PASS. Any FAIL is a stop condition: resolve it and re-run the Dry Run.

### Step 4. Manually validate RDS sessions

The scripts cannot see sessions on other hosts. On **every** relevant session host run:

```powershell
quser /server:<sessionhost>
```

Check both Active and Disconnected sessions. The user must have none.

### Step 5. Rehearse with `-WhatIf`

```powershell
.\Invoke-FSLogixArchive-Execute.ps1 -UserId "jane.doe" -ProfileShare "\\fs01\FSLogix_Profiles" -WhatIf
```

Confirm the source and destination shown in the REVIEW BEFORE MOVE summary. No data changes.

### Step 6. Execute

```powershell
.\Invoke-FSLogixArchive-Execute.ps1 -UserId "jane.doe" -ProfileShare "\\fs01\FSLogix_Profiles"
```

1. Safety checks run again (disabled account, exact folder, SMB handles, mounted VHD).
2. Type `YES` to confirm `quser` was checked on all RDS hosts.
3. Review the summary (user, SID, server, source, destination, files, folders, size).
4. Type `ARCHIVE <userid>` to authorise this exact move.
5. Answer **Yes** to the PowerShell Confirm prompt.
6. The script verifies: source absent, archive present, file count, folder count and byte total match.

Expected final line: `FINAL RESULT: ARCHIVAL COMPLETED; BASIC INVENTORY VERIFIED.` The move stays within the same share, so it is fast and copies no data between servers.

### Step 7. Verify

On the file server, open `<share>\_InactiveArchive_yyyyMMdd`. Confirm the profile folder is present with its VHD/VHDX of the expected size, and that the original folder no longer exists at the share root.

## 7. Procedure: bulk

Create a CSV with a `UserId` header (a plain list of IDs also works). Every user must already be disabled.

```
UserId
jane.doe
john.smith
```

Dry run (inventory and checks for every user; all-users report):

```powershell
.\Invoke-FSLogixArchive-DryRun-Bulk.ps1 -CsvPath C:\Temp\users.csv -ProfileShare "\\fs01\FSLogix_Profiles"
```

Result is `ALL_READY` or `BATCH_BLOCKED`. Resolve every blocked user and re-run.

Rehearsal, then execution (after the manual `quser` check on every session host):

```powershell
.\Invoke-FSLogixArchive-Execute-Bulk.ps1 -CsvPath C:\Temp\users.csv -ProfileShare "\\fs01\FSLogix_Profiles" -WhatIf
.\Invoke-FSLogixArchive-Execute-Bulk.ps1 -CsvPath C:\Temp\users.csv -ProfileShare "\\fs01\FSLogix_Profiles" -RdsSessionsValidated
```

- `-RdsSessionsValidated` is required to execute and is recorded in the report
- The script prints the users that passed and asks you to type the exact phrase `ARCHIVE <n> USERS ON <SERVER>`
- **Users that fail a check are recorded and skipped; the rest of the batch still proceeds.** If you want a strict all-or-nothing batch, use `Invoke-FSLogixBulkArchive.ps1` (AD module version) instead
- Before each move the script re-checks the account, SID, destination, source folder, SMB handles, mounted images and that the inventory has not changed
- A profile already present in any `_InactiveArchive_*` folder is reported as `AlreadyArchivedReview` and not moved
- Output: a detail CSV, a summary CSV and a transcript in the log folder

Bulk statuses: `ArchivedVerified`, `ArchivedVerificationFailed`, `AlreadyArchivedReview`, `Blocked`, `Cancelled`, `WhatIfReady`, `RunAborted`.

## 8. Built-in safety controls

- Only disabled AD accounts are processed
- The profile folder must match exactly; no wildcard matching
- The move is blocked if SMB handles are open or a VHD/VHDX is mounted on the server
- Manual `quser` confirmation is required for every RDS host, including disconnected sessions
- A typed authorisation plus a PowerShell Confirm prompt (single user), or an exact batch phrase (bulk)
- Data is moved, never deleted; post-move verification compares counts and byte totals
- Every run writes a transcript and CSV for audit

## 9. Troubleshooting and stop conditions

| Symptom | Action |
|---|---|
| "Run locally on `<host>`" | Run the script on the file server hosting the share. For an alias or DFS path pass `-FileServer <actual host>` |
| LDAP lookup errors | The server must be domain-joined and reach a domain controller. Check the account name |
| AD account disabled = FAIL | Account is still enabled. Do not proceed; disable it through the approved process first |
| Profile folder not found | Check the share, the spelling, and `-FolderNameFormat`. Profiles may be on another file server |
| SMB open handles found | A client still has the profile open. Identify the session (`Get-SmbOpenFile`, `quser`), have it logged off, re-run the Dry Run. Handles are never closed by the scripts |
| Mounted VHD/VHDX found | The container is attached on this server. Dismount only after confirming the user is signed out, then re-run |
| Post-move verification failed | Do not retry blindly. Keep the transcript and CSV, check both the source and archive folders, and escalate |

## 10. Restoring an archived profile

Confirm the user is signed out of all RDS hosts, then move the profile folder from `_InactiveArchive_<date>` back to the root of the profile share. Record the change in the same request. Retention and eventual permanent deletion of archived profiles should follow your approved retention policy.

## 11. Notes

- The VHD/VHDX check only sees images attached to the server the script runs on.
- Reports are always written, including under `-WhatIf`.
- Validate on a test account before first production use.
