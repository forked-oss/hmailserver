# Application Security Review — hmailserver

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [HIGH] Unauthenticated COM server-admin when administrator password is unset

- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Impact:** Full mail server administration without credentials

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.
