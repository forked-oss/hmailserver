# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-02 (scheduled cron)
**Branch:** `cursor/application-security-review-bcf6`

## Summary

This review documents **1** validated finding(s) at medium severity or above.

## 1. [HIGH] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Network client reaching hMailServer COM interface

**Controlled input:** COM authentication when AdministratorPassword is empty

**Attack path:** COMAuthentication allows server-admin without password validation

**Impact:** Full mail server administrative control without credentials
