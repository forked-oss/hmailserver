# Application Security Review Findings

**Repository:** hmailserver
**Commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Branch:** `cursor/application-security-review-df00`
**Scan date:** 2026-06-03 (scheduled review)

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [High] Unauthenticated COM server-admin when administrator password is unset

- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Attacker:** Local or remote client able to reach the hMailServer COM interface when admin password is empty
- **Controlled input:** COM API calls without valid administrator credentials
- **Attack path:** Authentication path allows server-admin access when no administrator password is configured.
- **Impact:** Full mail server configuration and message access without authentication.
- **Remediation:** Require password setup before exposing admin COM; fail closed on empty password.
