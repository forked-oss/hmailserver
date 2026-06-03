# Application Security Review

Commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`  
Branch: `cursor/application-security-review-116d`

## Findings

### 1. [High] Unauthenticated COM server-admin when administrator password is unset

- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Attacker:** Any local or remote client that can reach the hMailServer COM interface when no administrator password is configured
- **Controlled input:** COM API calls without valid credentials
- **Attack path:** Authentication succeeds when the administrator password is empty, granting full server administration.
- **Impact:** Full mail server configuration and data access without credentials on misconfigured deployments.
- **Remediation:** Require a strong administrator password at install time and reject unauthenticated COM admin access.
