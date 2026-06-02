# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-02

## Summary

**4** validated finding(s) at medium severity or above.

### 1. [MEDIUM] Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** N/A

**Controlled input:** N/A

**Attack path:** N/A

**Impact:** N/A

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 2. [HIGH] Remote JScript injection via OnDeliveryFailed from crafted SMTP error text

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote SMTP server operator receiving outbound delivery from hMailServer

**Controlled input:** SMTP permanent failure reply text embedded in recipient error_message

**Attack path:** FireOnDeliveryFailed embeds remote error in JScript with only single-quote escaping; ScriptServer executes via IActiveScript

**Impact:** Remote code execution as hMailServer Windows service account when event scripting with JScript enabled

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 3. [MEDIUM] JScript injection via OnExternalAccountDownload from crafted POP3 UID

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Operator of malicious POP3 server configured as external fetch account

**Controlled input:** POP3 UIDL response UID string passed as sRemoteUID

**Attack path:** FireOnExternalAccountDownload embeds UID in JScript with insufficient escaping and ScriptServer executes it

**Impact:** Service-account RCE when external fetch points to attacker-controlled POP3 and JScript scripting enabled

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 4. [HIGH] Script injection via mail authentication password in OnClientValidatePassword

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote SMTP/IMAP/POP3 client

**Controlled input:** Authentication password

**Attack path:** Password embedded in script Call string with insufficient escaping when event scripting enabled

**Impact:** Arbitrary VBScript/JScript as hMailServer service account

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
