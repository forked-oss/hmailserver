# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-1987`

## Summary

This review documents **1** validated finding(s) at medium severity or above.

## 1. [HIGH] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Local attacker on Windows host

**Controlled input:** COM API calls when admin password empty

**Attack path:** COMAuthentication allows server-admin without credentials

**Impact:** Full mail server administration

