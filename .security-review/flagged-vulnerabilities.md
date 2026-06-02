# Application Security Review — hmailserver

Scanned commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`
Detected: 2026-06-02T05:08:41-07:00

Validated medium, high, and critical findings with end-to-end attack paths.

## 1. [HIGH] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Any local or remote client that can reach the hMailServer COM interface when no administrator password is configured

**Controlled input:** COM API calls without valid credentials when password hash is empty

**Attack path:** COMAuthentication allows server-admin access when administrator password is unset, granting full mail server configuration and control

**Impact:** Full administrative control of mail server without authentication
