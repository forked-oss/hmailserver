# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-0a64`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [HIGH] Script injection via mail authentication password in OnClientValidatePassword

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote SMTP/IMAP/POP3 client

**Controlled input:** Authentication password

**Attack path:** Password embedded in script Call string with insufficient escaping when event scripting enabled

**Impact:** Arbitrary VBScript/JScript as hMailServer service account

**Remediation:** Use parameterized script invocation or disable scripting for auth events

## 2. [HIGH] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Local or remote client reaching COM API when admin password empty

**Controlled input:** COM connect without credentials

**Attack path:** Authentication allows server-admin when password unset

**Impact:** Full mail server configuration compromise

**Remediation:** Require explicit admin password before exposing COM admin interface
