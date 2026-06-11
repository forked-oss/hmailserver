# Application Security Review

**Commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`  
**Scan date:** 2026-06-10 (PST)

## Findings

### 1. [HIGH] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

| Field | Detail |
|-------|--------|
| Attacker | Any local or remote client that can reach the hMailServer COM/admin interface when no administrator password is configured |
| Controlled input | COM API calls without valid credentials on default install |
| Attack path | Authentication layer permits server-admin operations when administrator password is empty or unset |
| Impact | Full mail server administration including account creation, routing changes, and configuration tampering |

**Remediation:** Require administrator password setup before exposing admin interfaces; reject unauthenticated admin COM calls.
