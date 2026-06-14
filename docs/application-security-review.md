# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-13 (PST)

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
- **Controlled input:** Password during AUTH/LOGIN/PASS such as `x" & CreateObject("WScript.Shell").Run("cmd.exe /c ...") & "`
- **Attack path:** PasswordValidator calls FireOnClientValidatePassword; VBScript `""` escaping is string concatenation not neutralization; ScriptServer executes injected call via IActiveScript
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

## 5. [HIGH] Remote code execution via JScript injection in OnClientValidatePassword when server scripting uses JScript

- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Unauthenticated network client authenticating via SMTP/IMAP/POP3 when scripting is enabled with OnClientValidatePassword handler and JScript language selected
- **Controlled input:** Password such as `\'+malicious_jscode//`
- **Attack path:** JScript branch escapes `'` to `\'` without first escaping `\`; inserted into single-quoted `OnClientValidatePassword(HMAILSERVER_ACCOUNT, '...')` call, breaking out of the string and executing attacker code
- **Impact:** Remote code execution as hMailServer Windows service account

## 6. [MEDIUM] Remote code execution via JScript injection in OnDeliveryFailed using attacker-controlled SMTP error text

- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Remote SMTP server returning bounce text to hMailServer during outbound delivery
- **Controlled input:** SMTP error response text stored in `sErrorMessage`
- **Attack path:** Same flawed `'` escaping without `\` neutralization in JScript branch of `FireOnDeliveryFailed`
- **Impact:** Remote code execution as hMailServer service account when JScript scripting is enabled

## 7. [MEDIUM] Remote code execution via JScript injection in OnExternalAccountDownload using attacker-controlled POP3 UID

- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Malicious remote POP3 server configured as a fetch account
- **Controlled input:** POP3 UIDL value in `sRemoteUID`
- **Attack path:** `sRemoteUIDCopy.Replace("'", "\\'")` without prior backslash escaping in JScript branch of `FireOnExternalAccountDownload`
- **Impact:** Remote code execution as hMailServer service account when JScript scripting is enabled

## 8. [HIGH] ClamAV INSTREAM protocol corruption causing silent antivirus bypass

- **Location:** `hmailserver/source/Server/Common/AntiVirus/ClamAVVirusScanner.cpp`
- **Attacker:** Any remote email sender when ClamAV scanning is enabled
- **Controlled input:** Email body content being scanned; the bug is unconditional in the scanner implementation
- **Attack path:** ClamAV INSTREAM requires 4-byte big-endian chunk sizes; code sends `std::to_string` of each byte instead of raw binary; ClamAV mis-parses sizes, scan fails, and `VirusScanner::ScanFile_` logs the error then returns `NoVirusFound`
- **Impact:** Complete silent bypass of ClamAV antivirus for every scanned message
