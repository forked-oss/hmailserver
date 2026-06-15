# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-14 (PST)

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

## 9. [HIGH] Unauthenticated SMTP ETRN releases held outbound mail for configured routes

- **Location:** `hmailserver/source/Server/SMTP/SMTPConnection.cpp`
- **Attacker:** Any remote client that can connect to the SMTP port
- **Controlled input:** `ETRN <route-domain>` command in HEADER state without prior AUTH
- **Attack path:** `ProtocolETRN_` is dispatched from HEADER without `CheckStartTlsRequired_` or authentication; matching route names trigger SQL that flips held messages (`messagetype` 3) back to immediate delivery
- **Impact:** Remote unauthenticated queue flushing, forced mass delivery, and delivery-timing manipulation for routes configured with ETRN hold semantics

## 10. [MEDIUM] WebAdmin stores cleartext mailbox passwords in PHP sessions

- **Location:** `hmailserver/source/WebAdmin/background_login.php`
- **Attacker:** Attacker with read access to PHP session storage or who hijacks a session
- **Controlled input:** Victim administrator password entered at login
- **Attack path:** `background_login.php` stores `session_password` and `initialize.php` re-authenticates to COM on every request using the stored cleartext password
- **Impact:** Permanent credential disclosure beyond session impersonation when session files, backups, or shared hosting session paths leak

## 11. [MEDIUM] State-changing WebAdmin operations use GET with CSRF token in URL

- **Location:** `hmailserver/source/WebAdmin/hm_domains.php`
- **Attacker:** Remote attacker who obtains a victim admin CSRF token from Referer, logs, or browser history
- **Controlled input:** `csrftoken` query parameter on `background_*_save` delete links triggered via GET
- **Attack path:** `index.php` validates CSRF for background pages on GET; destructive delete links embed the token in the URL and rely only on JavaScript `confirm()`
- **Impact:** Cross-site request forgery against logged-in administrators enabling domain, account, route, and rule deletion

## 12. [MEDIUM] COM ValidatePassword bypasses SMTP/IMAP/POP3 auto-ban brute-force protection

- **Location:** `hmailserver/source/Server/COM/InterfaceAccount.cpp`
- **Attacker:** Domain administrator or attacker with COM or WebAdmin access to account objects
- **Controlled input:** Repeated password guesses passed to `IInterfaceAccount::ValidatePassword`
- **Attack path:** `ValidatePassword` calls `PasswordValidator` directly with no `AccountLogon` failure tracking; unlike protocol AUTH it never increments `hm_logon_failures` or triggers auto-ban disconnects
- **Impact:** Unlimited offline password guessing against mailbox accounts while evading server-wide brute-force auto-ban mitigations

## 13. [MEDIUM] Predictable WebAdmin CSRF tokens when OpenSSL extension is unavailable

- **Location:** `hmailserver/source/WebAdmin/include/functions.php`
- **Attacker:** Remote attacker targeting PHP builds without `openssl_random_pseudo_bytes`
- **Controlled input:** Predictable `session_csrf_token` derived from `mt_rand` and `sha1`
- **Attack path:** `generate_random_string` falls back to `sha1(strval(mt_rand()))` when OpenSSL is missing; CSRF tokens for destructive GET actions become enumerable
- **Impact:** CSRF protection bypass enabling administrative delete and configuration actions against affected PHP deployments

