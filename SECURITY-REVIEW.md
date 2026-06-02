# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-02

## Summary

**2** validated finding(s) at medium severity or above.

### 1. [HIGH] Script injection via mail authentication password in OnClientValidatePassword

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote SMTP/IMAP/POP3 client

**Controlled input:** Authentication password

**Attack path:** Password embedded in script Call string with insufficient escaping when event scripting enabled

**Impact:** Arbitrary VBScript/JScript as hMailServer service account

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 2. [MEDIUM] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Local or remote client reaching the COM interface when no administrator password is configured

**Controlled input:** COM API calls without valid credentials

**Attack path:** Authentication allows access when administrator password is empty

**Impact:** Full server administration without credentials

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
