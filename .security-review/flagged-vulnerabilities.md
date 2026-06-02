# Application Security Review — hmailserver

Scanned commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`
Detected: 2026-06-02T04:00:00-07:00

Validated medium, high, and critical findings with end-to-end attack paths.

## 1. [MEDIUM] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Any local or remote client with DCOM/COM access to hMailServer.Application

**Controlled input:** Empty administrator password at first connect

**Attack path:** Authenticate with empty password grants server-admin; no rate limiting or lockout on COM auth

**Impact:** Full mail server configuration and account control without credentials

## 2. [CRITICAL] OnClientValidatePassword event handler code injection enables remote code execution

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Unauthenticated remote attacker on SMTP/IMAP/POP3 with valid mailbox username when scripting and OnClientValidatePassword handler enabled

**Controlled input:** Password string during AUTH/LOGIN with VBScript or JScript injection payload

**Attack path:** Password embedded into dynamically compiled ActiveScript via FireEvent with insufficient escaping; injected code executes as hMailServer service account

**Impact:** Remote code execution and optional authentication bypass on mail server host

## 3. [HIGH] OnDeliveryFailed event handler code injection via crafted recipient address enables RCE

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote SMTP sender who can inject mail into the delivery queue

**Controlled input:** Recipient address with quoted local-part containing script breakout characters

**Attack path:** VBScript handler strips double quotes from recipient before embedding into ActiveScript; breakout from string literal executes arbitrary script as service account

**Impact:** Remote code execution as hMailServer service account when OnDeliveryFailed handler configured

## 4. [HIGH] Authenticated mailbox users can trigger SSRF via External Fetch COM API

**Location:** `hmailserver/source/Server/COM/InterfaceFetchAccount.cpp`

**Attacker:** Authenticated mailbox user with COM/DCOM access to hMailServer.Application

**Controlled input:** FetchAccount ServerAddress and Port via COM put_ServerAddress/put_Port and DownloadNow

**Attack path:** InterfaceFetchAccount Save and DownloadNow lack admin checks; ExternalFetch connects to attacker-chosen host without private IP filtering

**Impact:** Server-side SSRF and internal port scanning from hMailServer service identity

## 5. [MEDIUM] OnExternalAccountDownload event handler code injection via POP3 UID strings

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Operator of remote POP3 server configured as external fetch account

**Controlled input:** POP3 UIDL response UID strings passed to OnExternalAccountDownload

**Attack path:** UID embedded into ActiveScript event caller with insufficient escaping; same FireEvent RCE path

**Impact:** Remote code execution as service account when external fetch and event handler configured
