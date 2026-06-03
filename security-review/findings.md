# Application Security Review — hMailServer

**Commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`  
**Branch:** `cursor/application-security-review-1c80`  
**Scanned:** 2026-06-02

## Findings

### 1. [HIGH] Script injection via mail authentication password in `OnClientValidatePassword`

| Field | Detail |
|-------|--------|
| **Location** | `hmailserver/source/Server/Common/Scripting/Events.cpp` |
| **Attacker** | Remote SMTP/IMAP/POP3 client |
| **Controlled input** | Authentication password |
| **Attack path** | Password embedded in script `Call` string with insufficient escaping when event scripting is enabled |
| **Impact** | Arbitrary VBScript/JScript as hMailServer service account |

### 2. [MEDIUM] Unauthenticated COM server-admin when administrator password is unset

| Field | Detail |
|-------|--------|
| **Location** | `hmailserver/source/Server/COM/COMAuthentication.cpp` |
| **Attacker** | Local or remote caller with COM access to hMailServer when no admin password is configured |
| **Controlled input** | COM authentication attempt with empty password |
| **Attack path** | Empty-password path grants server admin without credential verification |
| **Impact** | Full mail server configuration and data access |

### 3. [HIGH] Script injection via remote SMTP error text in `OnDeliveryFailed`

| Field | Detail |
|-------|--------|
| **Location** | `hmailserver/source/Server/Common/Scripting/Events.cpp` |
| **Attacker** | Remote SMTP server operator (attacker-controlled MX) when hMailServer delivers outbound mail to attacker domain |
| **Controlled input** | SMTP 5xx response body stored as recipient error message |
| **Attack path** | `SMTPClientConnection` stores remote reply in `SetErrorMessage`; permanent failure fires `OnDeliveryFailed` which embeds error text in `sEventCaller` with broken escaping (VBScript strips quotes; JScript only escapes `\r\n` not bare `\n`); `ScriptServer::FireEvent` executes concatenated script |
| **Impact** | Arbitrary code execution as Windows service account when event scripting and `OnDeliveryFailed` handler are enabled |
