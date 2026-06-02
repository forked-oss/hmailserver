# Application Security Review — hmailserver

Scanned commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`
Detected: 2026-06-02T03:19:18-07:00

Validated medium, high, and critical findings with end-to-end attack paths.

## 1. [MEDIUM] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Reported:** https://github.com/forked-oss/hmailserver/pull/6

## 2. [CRITICAL] OnClientValidatePassword event handler code injection enables remote code execution

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Unauthenticated remote attacker on SMTP/IMAP/POP3 with valid mailbox username when scripting and OnClientValidatePassword handler enabled

**Controlled input:** Password string during AUTH/LOGIN with VBScript or JScript injection payload

**Attack path:** Password embedded into dynamically compiled ActiveScript via FireEvent; injected code executes as hMailServer service account

**Impact:** Remote code execution and optional authentication bypass on mail server host

## 3. [HIGH] OnDeliveryFailed event handler code injection via remote SMTP error text enables RCE

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote party causing outbound SMTP delivery failures to attacker-controlled MX

**Controlled input:** Remote SMTP multi-line error reply embedded into delivery failure error_message

**Attack path:** SMTPClientConnection stores remote reply; FireOnDeliveryFailed injects error text into VBScript/JScript without proper escaping

**Impact:** Remote code execution as hMailServer service account without mailbox credentials

## 4. [HIGH] Authenticated mailbox users can trigger SSRF via External Fetch COM API

**Location:** `hmailserver/source/Server/ExternalFetcher/ExternalFetch.cpp`

**Attacker:** Any authenticated mailbox user with COM/DCOM access to hMailServer.Application

**Controlled input:** FetchAccount ServerAddress and Port via COM Add/Save/DownloadNow

**Attack path:** InterfaceFetchAccount mutates fetch account without admin check; ExternalFetch connects to attacker-chosen host:port without private IP filtering

**Impact:** Server-side SSRF and internal port scanning from hMailServer service identity

## 5. [MEDIUM] OnExternalAccountDownload event handler code injection via POP3 UID strings

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Operator of remote POP3 server configured as external fetch account

**Controlled input:** POP3 UIDL response UID strings passed to OnExternalAccountDownload

**Attack path:** UID embedded into ActiveScript event caller with insufficient escaping; same FireEvent RCE path

**Impact:** Remote code execution as service account when external fetch and event handler configured
