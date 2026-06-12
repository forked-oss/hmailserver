# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [HIGH] Unauthenticated COM server-admin when password unset

- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Attacker:** Network client to hMailServer COM
- **Controlled input:** COM calls when AdministratorPassword empty
- **Attack path:** COMAuthentication allows admin without password
- **Impact:** Full mail server administration
