# Application Security Review — hmailserver

**Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
**Review date:** 2026-06-18 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [HIGH] Unauthenticated COM server-admin when administrator password is unset

- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Attacker:** Any local or remote client that can reach the COM API when the administrator password is empty
- **Controlled input:** COM `Application.Authenticate` with an empty administrator password
- **Attack path:** Authentication succeeds when the stored administrator password is unset, granting full server administration
- **Impact:** Full mail server configuration and account management without credentials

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
- **Attacker:** Unauthenticated network client authenticating via SMTP/IMAP/POP3 when JScript OnClientValidatePassword handler is enabled
- **Controlled input:** Password such as `\'+malicious_jscode//`
- **Attack path:** JScript branch escapes single quotes without first escaping backslash allowing breakout from OnClientValidatePassword string argument
- **Impact:** Remote code execution as hMailServer Windows service account

## 6. [MEDIUM] Remote code execution via JScript injection in OnDeliveryFailed using attacker-controlled SMTP error text

- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Remote SMTP server returning bounce text to hMailServer during outbound delivery
- **Controlled input:** SMTP error response text in sErrorMessage
- **Attack path:** JScript branch of FireOnDeliveryFailed uses flawed quote escaping without backslash neutralization
- **Impact:** Remote code execution as hMailServer service account when JScript scripting is enabled

## 7. [MEDIUM] Remote code execution via JScript injection in OnExternalAccountDownload using attacker-controlled POP3 UID

- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Malicious remote POP3 server configured as a fetch account
- **Controlled input:** POP3 UIDL value in sRemoteUID
- **Attack path:** JScript branch of FireOnExternalAccountDownload uses Replace quote without backslash escaping
- **Impact:** Remote code execution as hMailServer service account when JScript scripting is enabled

## 8. [HIGH] ClamAV INSTREAM protocol corruption causing silent antivirus bypass

- **Location:** `hmailserver/source/Server/Common/AntiVirus/ClamAVVirusScanner.cpp`
- **Attacker:** Any remote email sender when ClamAV scanning is enabled
- **Controlled input:** Email body content being scanned; bug is unconditional in scanner implementation
- **Attack path:** ClamAV INSTREAM chunk sizes sent as std::to_string of each byte not raw binary; scan fails and VirusScanner returns NoVirusFound
- **Impact:** Complete silent bypass of ClamAV antivirus for every scanned message

## 9. [HIGH] Unauthenticated SMTP ETRN releases held outbound mail for configured routes

- **Location:** `hmailserver/source/Server/SMTP/SMTPConnection.cpp`
- **Attacker:** Any remote client that can connect to the SMTP port
- **Controlled input:** ETRN `<route-domain>` command in HEADER state without prior AUTH
- **Attack path:** ProtocolETRN_ is dispatched from HEADER without CheckStartTlsRequired_ or authentication; matching route names trigger SQL that flips held messages back to immediate delivery
- **Impact:** Remote unauthenticated queue flushing, forced mass delivery, and delivery-timing manipulation for routes configured with ETRN hold semantics

## 10. [MEDIUM] WebAdmin stores cleartext mailbox passwords in PHP sessions

- **Location:** `hmailserver/source/WebAdmin/background_login.php`
- **Attacker:** Attacker with read access to PHP session storage or who hijacks a session
- **Controlled input:** Victim administrator password entered at login
- **Attack path:** background_login.php stores session_password and initialize.php re-authenticates to COM on every request using the stored cleartext password
- **Impact:** Permanent credential disclosure beyond session impersonation when session files, backups, or shared hosting session paths leak

## 11. [MEDIUM] State-changing WebAdmin operations use GET with CSRF token in URL

- **Location:** `hmailserver/source/WebAdmin/hm_domains.php`
- **Attacker:** Remote attacker who obtains a victim admin CSRF token from Referer, logs, or browser history
- **Controlled input:** csrftoken query parameter on background_*_save delete links triggered via GET
- **Attack path:** index.php validates CSRF for background pages on GET; destructive delete links embed the token in the URL and rely only on JavaScript confirm()
- **Impact:** Cross-site request forgery against logged-in administrators enabling domain, account, route, and rule deletion

## 12. [MEDIUM] COM ValidatePassword bypasses SMTP/IMAP/POP3 auto-ban brute-force protection

- **Location:** `hmailserver/source/Server/COM/InterfaceAccount.cpp`
- **Attacker:** Domain administrator or attacker with COM or WebAdmin access to account objects
- **Controlled input:** Repeated password guesses passed to IInterfaceAccount::ValidatePassword
- **Attack path:** ValidatePassword calls PasswordValidator directly with no AccountLogon failure tracking; unlike protocol AUTH it never increments hm_logon_failures or triggers auto-ban disconnects
- **Impact:** Unlimited offline password guessing against mailbox accounts while evading server-wide brute-force auto-ban mitigations

## 13. [MEDIUM] Predictable WebAdmin CSRF tokens when OpenSSL extension is unavailable

- **Location:** `hmailserver/source/WebAdmin/include/functions.php`
- **Attacker:** Remote attacker targeting PHP builds without openssl_random_pseudo_bytes
- **Controlled input:** Predictable session_csrf_token derived from mt_rand and sha1
- **Attack path:** generate_random_string falls back to sha1(strval(mt_rand())) when OpenSSL is missing; CSRF tokens for destructive GET actions become enumerable
- **Impact:** CSRF protection bypass enabling administrative delete and configuration actions against affected PHP deployments

## 14. [HIGH] Remote code execution via unsanitized custom antivirus scanner command line

- **Location:** `hmailserver/source/Server/Common/AntiVirus/CustomVirusScanner.cpp`
- **Attacker:** Server administrator via WebAdmin COM or CSRF against logged-in admin
- **Controlled input:** CustomScannerExecutable or TestCustomerScanner Executable parameter with shell metacharacters
- **Attack path:** CustomVirusScanner builds command line from admin path and ProcessLauncher CreateProcess executes it; background_ajax_virustest.php TestType External passes attacker Executable directly
- **Impact:** Arbitrary command execution as hMailServer Windows service account on scan or test

## 15. [MEDIUM] WebAdmin SSRF via antivirus test AJAX endpoints

- **Location:** `hmailserver/source/WebAdmin/background_ajax_virustest.php`
- **Attacker:** Server administrator with WebAdmin session or CSRF against logged-in admin
- **Controlled input:** Hostname and Port on ClamAV test AJAX requests
- **Attack path:** ADMIN_SERVER-gated AJAX handlers pass attacker Hostname and Port to TestClamAVScanner initiating outbound TCP from mail server
- **Impact:** Internal network reconnaissance and blind SSRF to cloud metadata and internal services from hMailServer host

## 16. [HIGH] Rule-action ScriptFunction script injection via COM bypassing WebAdmin restrictions *(new this scan)*

- **Location:** `hmailserver/source/Server/SMTP/RuleApplier.cpp`
- **Attacker:** Authenticated COM caller such as a domain administrator when UseScriptServer is enabled
- **Controlled input:** RuleAction.ScriptFunction function name string set through COM put_ScriptFunction
- **Attack path:** WebAdmin blocks eRARunScriptFunction for non-server-admins in background_rule_save.php but COM put_ScriptFunction has no equivalent check; ApplyAction_ScriptFunction concatenates attacker function name into Call or direct JScript execution in ScriptServer::FireEvent
- **Impact:** Arbitrary VBScript/JScript execution as hMailServer service account when event scripting is enabled

## 17. [MEDIUM] COM API bypasses WebAdmin rule-editing policy and privileged rule actions *(new this scan)*

- **Location:** `hmailserver/source/Server/COM/InterfaceDomain.cpp`
- **Attacker:** Authenticated domain administrator via COM
- **Controlled input:** Rule and action properties including Type, To, RouteID, and ScriptFunction on arbitrary domain mailboxes
- **Attack path:** InterfaceDomain::get_Accounts returns all domain accounts for domain admins; COM rule APIs ignore rule_editing_level and WebAdmin action-type restrictions that block privileged actions for non-server-admins
- **Impact:** Domain admin can silently add rules on arbitrary domain mailboxes including forward-all-mail and route manipulation, bypassing WebAdmin policy; chains to finding 16 for RCE when scripting is on

## 18. [MEDIUM] WebAdmin SpamAssassin connection-test SSRF *(new this scan)*

- **Location:** `hmailserver/source/WebAdmin/background_ajax_spamassassintest.php`
- **Attacker:** Authenticated WebAdmin server administrator or attacker chaining session/CSRF issues
- **Controlled input:** Hostname and Port parameters on SpamAssassin test AJAX requests
- **Attack path:** background_ajax_spamassassintest.php calls TestSpamAssassinConnection which resolves attacker hostname and opens outbound TCP from the mail server host
- **Impact:** Internal network reconnaissance and blind SSRF to cloud metadata and internal services from hMailServer host
