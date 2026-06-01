# Application Security Review Findings

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-01 (scheduled automation)

Validated medium, high, and critical issues with end-to-end attack paths.

## Script injection via mail authentication password in OnClientValidatePassword

- **Severity:** high
- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Remote SMTP/IMAP/POP3 client when event scripting enabled
- **Controlled input:** Authentication password
- **Attack path:** Password embedded in JScript/VBScript call with insufficient escaping
- **Impact:** Arbitrary script execution as hMailServer service account

## Remote code execution via script injection in OnDeliveryFailed SMTP error text **[NEW THIS SCAN]**

- **Severity:** high
- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Malicious recipient SMTP server when OnDeliveryFailed handler enabled
- **Controlled input:** Remote SMTP error message in FireOnDeliveryFailed
- **Attack path:** Weak JScript escaping on error_message allows breakout and ScriptServer execution
- **Impact:** RCE as hMailServer service account

## COM API grants server-administrator access without authentication when administrator password is unset **[NEW THIS SCAN]**

- **Severity:** medium
- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Attacker:** Local Windows principal with COM access
- **Controlled input:** Empty AdministratorPassword in hMailServer.ini
- **Attack path:** AttempAnonymousAuthentication on InterfaceApplication creation grants ServerAdmin
- **Impact:** Full administration including Database.ExecuteSQL

