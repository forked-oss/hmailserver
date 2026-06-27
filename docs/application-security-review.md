# Application Security Review

Automated security findings for **hmailserver**.

- **Generated:** 2026-06-27 02:03 UTC
- **Scanned commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`
- **Active findings:** 19

## Summary

| Severity | Count |
|----------|------:|
| critical | 1 |
| high | 7 |
| medium | 11 |

## Findings

### 1. Remote code execution via VBScript injection in OnClientValidatePassword when server scripting is enabled

- **Severity:** critical
- **Status:** active
- **Location:** hmailserver/source/Server/Common/Scripting/Events.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-12T19:00:22-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/28
- **Attacker:** Unauthenticated network client authenticating via SMTP/IMAP/POP3 when scripting is enabled with OnClientValidatePassword handler
- **Controlled input:** Password during AUTH/LOGIN/PASS such as x" & CreateObject("WScript.Shell").Run("cmd.exe /c ...") & "
- **Attack path:** PasswordValidator calls FireOnClientValidatePassword; VBScript "" escaping is string concatenation not neutralization; ScriptServer executes injected call via IActiveScript
- **Impact:** Remote code execution as hMailServer Windows service account

### 2. ClamAV INSTREAM protocol corruption causing silent antivirus bypass

- **Severity:** high
- **Status:** active
- **Location:** hmailserver/source/Server/Common/AntiVirus/ClamAVVirusScanner.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/29
- **Attacker:** Any remote email sender when ClamAV scanning is enabled
- **Controlled input:** Email body content being scanned; bug is unconditional in scanner implementation
- **Attack path:** ClamAV INSTREAM chunk sizes sent as std::to_string of each byte not raw binary; scan fails and VirusScanner returns NoVirusFound
- **Impact:** Complete silent bypass of ClamAV antivirus for every scanned message

### 3. Remote code execution via JScript injection in OnClientValidatePassword when server scripting uses JScript

- **Severity:** high
- **Status:** active
- **Location:** hmailserver/source/Server/Common/Scripting/Events.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/29
- **Attacker:** Unauthenticated network client authenticating via SMTP/IMAP/POP3 when JScript OnClientValidatePassword handler is enabled
- **Controlled input:** Password such as \'+malicious_jscode//
- **Attack path:** JScript branch escapes single quotes without first escaping backslash allowing breakout from OnClientValidatePassword string argument
- **Impact:** Remote code execution as hMailServer Windows service account

### 4. Remote code execution via VBScript injection in OnDeliveryFailed using attacker-controlled SMTP error text

- **Severity:** high
- **Status:** active
- **Location:** hmailserver/source/Server/Common/Scripting/Events.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-12T19:00:22-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/28
- **Attacker:** Remote party injecting mail to attacker-controlled MX domain when OnDeliveryFailed handler is enabled
- **Controlled input:** SMTP error response text from attacker downstream server
- **Attack path:** After delivery failure ExternalDelivery calls FireOnDeliveryFailed; quote stripping in error message allows VBScript injection executed by ScriptServer
- **Impact:** Remote code execution as hMailServer service account via outbound delivery failure handling

### 5. Remote code execution via unsanitized custom antivirus scanner command line

- **Severity:** high
- **Status:** active
- **Location:** hmailserver/source/Server/Common/AntiVirus/CustomVirusScanner.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-17T19:00:33-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/32
- **Attacker:** Server administrator via WebAdmin COM or CSRF against logged-in admin
- **Controlled input:** CustomScannerExecutable or TestCustomerScanner Executable parameter with shell metacharacters
- **Attack path:** CustomVirusScanner builds command line from admin path and ProcessLauncher CreateProcess executes it; background_ajax_virustest.php TestType External passes attacker Executable directly
- **Impact:** Arbitrary command execution as hMailServer Windows service account on scan or test

### 6. Rule-action ScriptFunction script injection via COM bypassing WebAdmin restrictions

- **Severity:** high
- **Status:** active
- **Location:** hmailserver/source/Server/SMTP/RuleApplier.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-18T19:01:42-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/33
- **Attacker:** Authenticated COM caller such as a domain administrator when UseScriptServer is enabled
- **Controlled input:** RuleAction.ScriptFunction function name string set through COM put_ScriptFunction
- **Attack path:** WebAdmin blocks eRARunScriptFunction for non-server-admins but COM put_ScriptFunction has no equivalent check; ApplyAction_ScriptFunction concatenates attacker function name into Call or direct JScript execution in ScriptServer::FireEvent
- **Impact:** Arbitrary VBScript/JScript execution as hMailServer service account when event scripting is enabled

### 7. Unauthenticated COM server-admin when administrator password is unset

- **Severity:** high
- **Status:** active
- **Location:** hmailserver/source/Server/COM/COMAuthentication.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-02T02:20:40-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/6
- **Attacker:** Remote client reaching hMailServer COM interface when AdministratorPassword is empty
- **Controlled input:** COM Authenticate call with empty password against default Administrator account
- **Attack path:** COMAuthentication grants server-admin when stored administrator password hash is unset without requiring credentials
- **Impact:** Full mail server administration including account creation, routing, and scripting configuration

### 8. Unauthenticated SMTP ETRN releases held outbound mail for configured routes

- **Severity:** high
- **Status:** active
- **Location:** hmailserver/source/Server/SMTP/SMTPConnection.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/30
- **Attacker:** Any remote client that can connect to the SMTP port
- **Controlled input:** ETRN <route-domain> command in HEADER state without prior AUTH
- **Attack path:** ProtocolETRN_ is dispatched from HEADER without CheckStartTlsRequired_ or authentication; matching route names trigger SQL that flips held messages back to immediate delivery
- **Impact:** Remote unauthenticated queue flushing, forced mass delivery, and delivery-timing manipulation for routes configured with ETRN hold semantics

### 9. COM API bypasses WebAdmin rule-editing policy and privileged rule actions

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/Server/COM/InterfaceDomain.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-18T19:01:42-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/33
- **Attacker:** Authenticated domain administrator via COM
- **Controlled input:** Rule and action properties including Type, To, RouteID, and ScriptFunction on arbitrary domain mailboxes
- **Attack path:** InterfaceDomain get_Accounts returns all domain accounts for domain admins; COM rule APIs ignore rule_editing_level and WebAdmin action-type restrictions that block privileged actions for non-server-admins
- **Impact:** Domain admin can silently add rules on arbitrary domain mailboxes including forward-all-mail and route manipulation bypassing WebAdmin policy; chains to ScriptFunction injection for RCE when scripting is on

### 10. COM ValidatePassword bypasses SMTP/IMAP/POP3 auto-ban brute-force protection

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/Server/COM/InterfaceAccount.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/30
- **Attacker:** Domain administrator or attacker with COM or WebAdmin access to account objects
- **Controlled input:** Repeated password guesses passed to IInterfaceAccount::ValidatePassword
- **Attack path:** ValidatePassword calls PasswordValidator directly with no AccountLogon failure tracking; unlike protocol AUTH it never increments hm_logon_failures or triggers auto-ban disconnects
- **Impact:** Unlimited offline password guessing against mailbox accounts while evading server-wide brute-force auto-ban mitigations

### 11. Predictable WebAdmin CSRF tokens when OpenSSL extension is unavailable

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/WebAdmin/include/functions.php
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/30
- **Attacker:** Remote attacker targeting PHP builds without openssl_random_pseudo_bytes
- **Controlled input:** Predictable session_csrf_token derived from mt_rand and sha1
- **Attack path:** generate_random_string falls back to sha1(strval(mt_rand())) when OpenSSL is missing; CSRF tokens for destructive GET actions become enumerable
- **Impact:** CSRF protection bypass enabling administrative delete and configuration actions against affected PHP deployments

### 12. Remote code execution via JScript injection in OnDeliveryFailed using attacker-controlled SMTP error text

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/Server/Common/Scripting/Events.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/29
- **Attacker:** Remote SMTP server returning bounce text to hMailServer during outbound delivery
- **Controlled input:** SMTP error response text in sErrorMessage
- **Attack path:** JScript branch of FireOnDeliveryFailed uses flawed quote escaping without backslash neutralization
- **Impact:** Remote code execution as hMailServer service account when JScript scripting is enabled

### 13. Remote code execution via JScript injection in OnExternalAccountDownload using attacker-controlled POP3 UID

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/Server/Common/Scripting/Events.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/29
- **Attacker:** Malicious remote POP3 server configured as a fetch account
- **Controlled input:** POP3 UIDL value in sRemoteUID
- **Attack path:** JScript branch of FireOnExternalAccountDownload uses Replace quote without backslash escaping
- **Impact:** Remote code execution as hMailServer service account when JScript scripting is enabled

### 14. State-changing WebAdmin operations use GET with CSRF token in URL

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/WebAdmin/hm_domains.php
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/30
- **Attacker:** Remote attacker who obtains a victim admin CSRF token from Referer, logs, or browser history
- **Controlled input:** csrftoken query parameter on background_*_save delete links triggered via GET
- **Attack path:** index.php validates CSRF for background pages on GET; destructive delete links embed the token in the URL and rely only on JavaScript confirm()
- **Impact:** Cross-site request forgery against logged-in administrators enabling domain, account, route, and rule deletion

### 15. WebAdmin SSRF via antivirus and anti-spam test AJAX endpoints

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/WebAdmin/background_ajax_virustest.php
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-17T19:00:33-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/32
- **Attacker:** Server administrator with WebAdmin session or CSRF against logged-in admin
- **Controlled input:** Hostname and Port on ClamAV test or SpamAssassin test AJAX requests
- **Attack path:** ADMIN_SERVER-gated AJAX handlers pass attacker Hostname and Port to TestClamAVScanner initiating outbound TCP from mail server
- **Impact:** Internal network reconnaissance and blind SSRF to cloud metadata and internal services from hMailServer host

### 16. WebAdmin SpamAssassin connection-test SSRF

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/WebAdmin/background_ajax_spamassassintest.php
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-18T19:01:42-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/33
- **Attacker:** Authenticated WebAdmin server administrator or attacker chaining session or CSRF issues
- **Controlled input:** Hostname and Port parameters on SpamAssassin test AJAX requests
- **Attack path:** background_ajax_spamassassintest.php calls TestSpamAssassinConnection which resolves attacker hostname and opens outbound TCP from the mail server host
- **Impact:** Internal network reconnaissance and blind SSRF to cloud metadata and internal services from hMailServer host

### 17. WebAdmin session fixation allows pre-auth session hijacking and full administrative takeover

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/WebAdmin/background_login.php
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-12T19:00:22-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/28
- **Attacker:** Remote attacker delivering crafted PHPSESSID to administrator before login
- **Controlled input:** PHPSESSID presented to victim before authentication
- **Attack path:** Login sets session_loggedin and stores cleartext password in session without session_regenerate_id; attacker reuses same session ID after victim authenticates
- **Impact:** Full WebAdmin and COM-level mail server administration without knowing admin password

### 18. WebAdmin stores cleartext mailbox passwords in PHP sessions

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/WebAdmin/background_login.php
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/hmailserver/pull/30
- **Attacker:** Attacker with read access to PHP session storage or who hijacks a session
- **Controlled input:** Victim administrator password entered at login
- **Attack path:** background_login.php stores session_password and initialize.php re-authenticates to COM on every request using the stored cleartext password
- **Impact:** Permanent credential disclosure beyond session impersonation when session files, backups, or shared hosting session paths leak
### 19. IMAP RENAME omits destination-parent Create ACL check on public folders

- **Severity:** medium
- **Status:** active
- **Location:** hmailserver/source/Server/IMAP/IMAPCommandRename.cpp
- **Commit:** 1909af082da83d608c2cffb98f6f33caaff4a65d
- **Detected (PST):** 2026-06-26T19:03:00-07:00
- **Attacker:** Authenticated IMAP user with DeleteMailbox on a shared public subfolder but without Create permission on the destination parent
- **Controlled input:** RENAME old-public-path new-public-path moving a folder under a different public parent
- **Attack path:** ConfirmPossibleToRename checks only PermissionDeleteMailbox on the source folder; unlike CREATE which requires PermissionCreate on the destination parent in ConfirmPossibleToCreate, RENAME adds the folder to pNewParentFolder without any Create ACL check
- **Impact:** Unauthorized reorganization of shared public folder hierarchy bypassing IMAP ACL Create restrictions when UseIMAPACL is enabled

