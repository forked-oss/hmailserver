# Application Security Review

Repository: **hmailserver**
Scanned commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`
Branch: `cursor/application-security-review-6a2c`

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [HIGH] Unauthenticated COM server-admin when administrator password is unset

- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Attacker:** Client that can reach hMailServer COM when no admin password is configured
- **Controlled input:** COM API calls without credentials
- **Attack path:** COMAuthentication allows unauthenticated administrative COM access when AdministratorPassword is empty
- **Impact:** Full mail server configuration and account control without authentication
- **Remediation:** Require password setup before exposing COM admin.
