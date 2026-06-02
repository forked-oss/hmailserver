# Application Security Review Findings

Scanned commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`

Validated medium, high, and critical issues with end-to-end attack paths.

## 1. [HIGH] Script injection via mail authentication password in OnClientValidatePassword

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote SMTP/IMAP/POP3 client when event scripting enabled

**Controlled input:** Authentication password

**Attack path:** Password embedded in script Call string with insufficient escaping; executed via IActiveScript

**Impact:** Arbitrary VBScript/JScript as hMailServer service account

## 2. [HIGH] Unauthenticated COM server-administrator access when administrator password is empty

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Any principal that can invoke hMailServer COM API locally or over DCOM

**Controlled input:** Default empty AdministratorPassword in hMailServer.ini

**Attack path:** COMAuthenticator constructor calls AttempAnonymousAuthentication elevating to server admin without Authenticate()

**Impact:** Full mail-server administration without credentials
