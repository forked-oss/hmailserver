# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-12 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [HIGH] Unauthenticated COM server-admin when administrator password is unset

- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Attacker:** Network client to hMailServer COM API
- **Controlled input:** COM calls when AdministratorPassword is empty
- **Attack path:** COMAuthentication allows admin-level operations without password validation
- **Impact:** Full mail server administration without credentials

## 2. [CRITICAL] Remote code execution via VBScript injection in OnClientValidatePassword when server scripting is enabled

- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Unauthenticated network client authenticating via SMTP/IMAP/POP3 when scripting is enabled with OnClientValidatePassword handler
- **Controlled input:** Password during AUTH/LOGIN/PASS such as x" & CreateObject("WScript.Shell").Run("cmd.exe /c ...") & "
- **Attack path:** PasswordValidator calls FireOnClientValidatePassword; VBScript "" escaping is string concatenation not neutralization; ScriptServer executes injected call via IActiveScript
- **Impact:** Remote code execution as hMailServer Windows service account

## 3. [HIGH] Remote code execution via VBScript injection in OnDeliveryFailed using attacker-controlled SMTP error text

- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Remote party injecting mail to attacker-controlled MX domain when OnDeliveryFailed handler is enabled
- **Controlled input:** SMTP error response text from attacker downstream server
- **Attack path:** After delivery failure ExternalDelivery calls FireOnDeliveryFailed; quote stripping in error message allows VBScript injection executed by ScriptServer
- **Impact:** Remote code execution as hMailServer service account via outbound delivery failure handling

## 4. [MEDIUM] WebAdmin session fixation allows pre-auth session hijacking and full administrative takeover

- **Location:** `hmailserver/source/WebAdmin/background_login.php`
- **Attacker:** Remote attacker delivering crafted PHPSESSID to administrator before login
- **Controlled input:** PHPSESSID presented to victim before authentication
- **Attack path:** Login sets session_loggedin and stores cleartext password in session without session_regenerate_id; attacker reuses same session ID after victim authenticates
- **Impact:** Full WebAdmin and COM-level mail server administration without knowing admin password
