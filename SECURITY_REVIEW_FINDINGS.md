# Application Security Review Findings

Scanned commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`

## High: Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Any principal that can instantiate the hMailServer COM object on the host

**Controlled input:** Default empty AdministratorPassword in hMailServer.ini

**Attack path:** AttempAnonymousAuthentication grants ServerAdmin when password is empty; privileged COM methods work without Authenticate()

**Impact:** Full mail-server administrative control including database access and service start/stop

**Remediation:** Require explicit authentication for all COM operations; reject anonymous server-admin when password is unset.

## High: Remote code execution via event-script injection in OnClientValidatePassword

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote SMTP/IMAP/POP3 client when event scripting is enabled

**Controlled input:** Authentication password with VBScript or JScript statement breaks

**Attack path:** Password embedded in dynamically built script Call string with quote-only escaping; ScriptServer::FireEvent executes via ActiveScript; Result.Value=0 bypasses password check

**Impact:** Authentication bypass and arbitrary script execution as hMailServer Windows service account

**Remediation:** Do not embed user input in script source; pass parameters through safe script object properties.

## High: Remote code execution via event-script injection in OnDeliveryFailed

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** External party who can cause hMailServer to deliver to an attacker-controlled SMTP server

**Controlled input:** SMTP error text returned by attacker's receiving server

**Attack path:** FireOnDeliveryFailed embeds remote error text into VBScript/JScript; VBScript branch strips quotes enabling string breakout; ScriptServer executes concatenated script

**Impact:** Remote code execution as hMailServer service account when event scripting is enabled

**Remediation:** Do not embed remote error strings in script source; use safe parameter passing.

## Medium: Unauthenticated SMTP ETRN releases held route mail queue

**Location:** `hmailserver/source/Server/SMTP/SMTPConnection.cpp`

**Attacker:** Any unauthenticated SMTP client that can reach the server

**Controlled input:** ETRN domain argument matching a configured ETRN route

**Attack path:** ProtocolETRN_ accepts ETRN in HEADER state without auth and updates held messages (type 3) to immediate delivery

**Impact:** Unauthorized queue manipulation forcing premature delivery of held outbound mail

**Remediation:** Require authentication or IP-range authorization before processing ETRN.

## Medium: Hardcoded BlowFish key makes stored mailbox and configuration passwords recoverable

**Location:** `hmailserver/source/Server/Common/Util/BlowFish.cpp`

**Attacker:** Anyone with read access to the hMailServer database or encrypted hMailServer.ini fields

**Controlled input:** Stored ciphertext from hm_accounts or configuration files

**Attack path:** BlowFish uses fixed compile-time key THIS_KEY_IS_NOT_SECRET; attacker decrypts offline

**Impact:** Mass recovery of mailbox credentials and potentially the database password

**Remediation:** Use per-installation random key stored in protected location or OS credential protection (DPAPI).
