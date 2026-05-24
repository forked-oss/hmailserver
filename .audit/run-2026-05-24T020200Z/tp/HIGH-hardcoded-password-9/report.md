# hardcoded-password

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | hmailserver |
| Commit | 1909af082da83d608c2cffb98f6f33caaff4a65d |
| File | /agent/repos/hmailserver/hmailserver/source/Addons/Utilities/RemoveUnusedAccounts.vbs |
| Line | 10 |

## Summary

Pattern `password\s*=\s*["\x27][^"\x27]{8,}` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
