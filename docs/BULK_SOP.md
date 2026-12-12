# SOP: FSLogix Bulk Profile Archival for Offboarded Users

| | |
|---|---|
| **Script** | `Invoke-FSLogixBulkArchive.ps1` |
| **Version** | 1.0 |
| **Trigger** | Manual, per offboarding batch |
| **Risk** | Low: profiles are moved, never deleted |

## 1. Purpose

Archive the FSLogix profile folders of many offboarded (disabled) users in one controlled run, with the same safety checks as the single-user procedure and an all-or-nothing pre-check gate.

## 2. Safety model

1. Every user in the CSV is checked first: AD account disabled, exact `Username_SID` folder, no mounted VHD/VHDX, no open SMB handles, archive destination free.
2. **If any user fails, the whole batch aborts and nothing is moved.**
3. Without `-Execute` the script is a dry run.
4. With `-Execute` the operator must type `ARCHIVE` (capitals) to confirm.
5. SMB handles are re-checked immediately before each move; file count and size are verified after it.
6. If a move fails, the run stops, remaining users are `NotAttempted`, and users already archived are **not** rolled back automatically.
7. The script never deletes data and never changes AD accounts.

## 3. Prerequisites

- Every user in the CSV is **already disabled** in AD through the approved offboarding process
- Every user is signed out of all session hosts
- Elevated PowerShell on the file server, or on a management machine with AD and remote CIM/SMB rights (then pass `-FileServer`)
- `ActiveDirectory` (RSAT) and `SmbShare` modules available
- Backup and retention requirements for the share confirmed

## 4. Input file

Create a CSV with a `UserId` header (sAMAccountName), for example `C:\Temp\users.csv`:

```
UserId,ApprovedForArchive
jane.doe,Yes
john.smith,Yes
```

- No user-count limit; duplicates and blank entries are rejected
- `ApprovedForArchive` is an optional per-user approval column. When present, every row must be `Yes`. Add `-RequireApproval` to make the column mandatory

## 5. Procedure

### Step 1. Open PowerShell as Administrator

```powershell
Set-ExecutionPolicy -Scope Process Bypass
cd C:\Temp
```

### Step 2. Dry run (no changes)

```powershell
.\Invoke-FSLogixBulkArchive.ps1 -CsvPath "C:\Temp\users.csv"
```

From a management machine:

```powershell
.\Invoke-FSLogixBulkArchive.ps1 -CsvPath "C:\Temp\users.csv" -FileServer fs01 -ProfileRoot "\\fs01\FSLogix_Profiles"
```

### Step 3. Review the result

Expected: `DRY RUN SUCCESSFUL` for all users, or `BATCH ABORTED`. For every user the CSV report in `C:\Temp\FSLogixCleanupLogs` shows SID, source folder, destination, status and message. Fix every failed user, then re-run the dry run until all pass.

### Step 4. Execute

Only after a fully successful dry run:

```powershell
.\Invoke-FSLogixBulkArchive.ps1 -CsvPath "C:\Temp\users.csv" -Execute
```

Review the list shown, then type `ARCHIVE` in capitals to proceed.

### Step 5. Verify

```powershell
Get-ChildItem "\\<fileserver>\<share>"
Get-ChildItem "\\<fileserver>\<share>\_InactiveArchive_yyyyMMdd"
```

Confirm each archived profile is in the archive folder and no longer at the share root.

### Step 6. Record

Review the final log and CSV, and attach both to the offboarding ticket.

## 6. Statuses

| Status | Meaning | Action |
|---|---|---|
| `PrecheckPassed` | Passed all checks (dry run) | Proceed to execute |
| `PrecheckFailed` | A check failed; batch aborted, nothing moved | Fix the cause in `Message`, re-run the dry run |
| `Archived` | Moved and verified | None |
| `ExecutionFailed` | Move or verification failed; run stopped | Inspect source and destination manually |
| `NotAttempted` | Skipped because an earlier user failed | Re-run after reconciling |

## 7. Failure handling

- If a run stops part-way, some users may already be archived. **Do not roll back automatically.** Reconcile the report, then re-run for the remaining users only.
- Rollback for any user: move the folder from `_InactiveArchive_yyyyMMdd` back to the share root with its original name.

## 8. Limitations

- The mounted-VHD query covers the file server only. Confirm sign-out on every session host (`quser /server:<host>`).
- The SMB check must run against the file server that hosts the share.
- If a check cannot run, treat the user as failed; the script does this.
- Validate 5 to 10 test accounts end to end before production use. Do not schedule this script; keep it manually triggered.
