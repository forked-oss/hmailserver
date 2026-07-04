# Application Security Review Findings

Repository: [hmailserver](https://github.com/forked-oss/hmailserver)

Total active findings: 22

## Unauthenticated COM server-admin when administrator password is unset

**Severity:** high

**Location:** hmailserver/source/Server/COM/COMAuthentication.cpp

**Attacker:** Remote client reaching hMailServer COM interface when AdministratorPassword is empty

**Controlled input:** COM Authenticate call with empty password against default Administrator account

**Attack path:** COMAuthentication grants server-admin when stored administrator password hash is unset without requiring credentials

**Impact:** Full mail server administration including account creation, routing, and scripting configuration

## Remote code execution via VBScript injection in OnClientValidatePassword when server scripting is enabled

**Severity:** critical

**Location:** hmailserver/source/Server/Common/Scripting/Events.cpp

**Attacker:** Unauthenticated network client authenticating via SMTP/IMAP/POP3 when scripting is enabled with OnClientValidatePassword handler

**Controlled input:** Password during AUTH/LOGIN/PASS such as x" & CreateObject("WScript.Shell").Run("cmd.exe /c ...") & "

**Attack path:** PasswordValidator calls FireOnClientValidatePassword; VBScript "" escaping is string concatenation not neutralization; ScriptServer executes injected call via IActiveScript

**Impact:** Remote code execution as hMailServer Windows service account

## ClamAV INSTREAM protocol corruption causing silent antivirus bypass

**Severity:** high

**Location:** hmailserver/source/Server/Common/AntiVirus/ClamAVVirusScanner.cpp

**Attacker:** Any remote email sender when ClamAV scanning is enabled

**Controlled input:** Email body content being scanned; bug is unconditional in scanner implementation

**Attack path:** ClamAV INSTREAM chunk sizes sent as std::to_string of each byte not raw binary; scan fails and VirusScanner returns NoVirusFound

**Impact:** Complete silent bypass of ClamAV antivirus for every scanned message

## Remote code execution via JScript injection in OnClientValidatePassword when server scripting uses JScript

**Severity:** high

**Location:** hmailserver/source/Server/Common/Scripting/Events.cpp

**Attacker:** Unauthenticated network client authenticating via SMTP/IMAP/POP3 when JScript OnClientValidatePassword handler is enabled

**Controlled input:** Password such as \'+malicious_jscode//

**Attack path:** JScript branch escapes single quotes without first escaping backslash allowing breakout from OnClientValidatePassword string argument

**Impact:** Remote code execution as hMailServer Windows service account

## Remote code execution via VBScript injection in OnDeliveryFailed using attacker-controlled SMTP error text

**Severity:** high

**Location:** hmailserver/source/Server/Common/Scripting/Events.cpp

**Attacker:** Remote party injecting mail to attacker-controlled MX domain when OnDeliveryFailed handler is enabled

**Controlled input:** SMTP error response text from attacker downstream server

**Attack path:** After delivery failure ExternalDelivery calls FireOnDeliveryFailed; quote stripping in error message allows VBScript injection executed by ScriptServer

**Impact:** Remote code execution as hMailServer service account via outbound delivery failure handling

## Remote code execution via unsanitized custom antivirus scanner command line

**Severity:** high

**Location:** hmailserver/source/Server/Common/AntiVirus/CustomVirusScanner.cpp

**Attacker:** Server administrator via WebAdmin COM or CSRF against logged-in admin

**Controlled input:** CustomScannerExecutable or TestCustomerScanner Executable parameter with shell metacharacters

**Attack path:** CustomVirusScanner builds command line from admin path and ProcessLauncher CreateProcess executes it; background_ajax_virustest.php TestType External passes attacker Executable directly

**Impact:** Arbitrary command execution as hMailServer Windows service account on scan or test

## Rule-action ScriptFunction script injection via COM bypassing WebAdmin restrictions

**Severity:** high

**Location:** hmailserver/source/Server/SMTP/RuleApplier.cpp

**Attacker:** Authenticated COM caller such as a domain administrator when UseScriptServer is enabled

**Controlled input:** RuleAction.ScriptFunction function name string set through COM put_ScriptFunction

**Attack path:** WebAdmin blocks eRARunScriptFunction for non-server-admins but COM put_ScriptFunction has no equivalent check; ApplyAction_ScriptFunction concatenates attacker function name into Call or direct JScript execution in ScriptServer::FireEvent

**Impact:** Arbitrary VBScript/JScript execution as hMailServer service account when event scripting is enabled

## Unauthenticated SMTP ETRN releases held outbound mail for configured routes

**Severity:** high

**Location:** hmailserver/source/Server/SMTP/SMTPConnection.cpp

**Attacker:** Any remote client that can connect to the SMTP port

**Controlled input:** ETRN <route-domain> command in HEADER state without prior AUTH

**Attack path:** ProtocolETRN_ is dispatched from HEADER without CheckStartTlsRequired_ or authentication; matching route names trigger SQL that flips held messages back to immediate delivery

**Impact:** Remote unauthenticated queue flushing, forced mass delivery, and delivery-timing manipulation for routes configured with ETRN hold semantics

## COM API bypasses WebAdmin rule-editing policy and privileged rule actions

**Severity:** medium

**Location:** hmailserver/source/Server/COM/InterfaceDomain.cpp

**Attacker:** Authenticated domain administrator via COM

**Controlled input:** Rule and action properties including Type, To, RouteID, and ScriptFunction on arbitrary domain mailboxes

**Attack path:** InterfaceDomain get_Accounts returns all domain accounts for domain admins; COM rule APIs ignore rule_editing_level and WebAdmin action-type restrictions that block privileged actions for non-server-admins

**Impact:** Domain admin can silently add rules on arbitrary domain mailboxes including forward-all-mail and route manipulation bypassing WebAdmin policy; chains to ScriptFunction injection for RCE when scripting is on

## COM ValidatePassword bypasses SMTP/IMAP/POP3 auto-ban brute-force protection

**Severity:** medium

**Location:** hmailserver/source/Server/COM/InterfaceAccount.cpp

**Attacker:** Domain administrator or attacker with COM or WebAdmin access to account objects

**Controlled input:** Repeated password guesses passed to IInterfaceAccount::ValidatePassword

**Attack path:** ValidatePassword calls PasswordValidator directly with no AccountLogon failure tracking; unlike protocol AUTH it never increments hm_logon_failures or triggers auto-ban disconnects

**Impact:** Unlimited offline password guessing against mailbox accounts while evading server-wide brute-force auto-ban mitigations

## Predictable WebAdmin CSRF tokens when OpenSSL extension is unavailable

**Severity:** medium

**Location:** hmailserver/source/WebAdmin/include/functions.php

**Attacker:** Remote attacker targeting PHP builds without openssl_random_pseudo_bytes

**Controlled input:** Predictable session_csrf_token derived from mt_rand and sha1

**Attack path:** generate_random_string falls back to sha1(strval(mt_rand())) when OpenSSL is missing; CSRF tokens for destructive GET actions become enumerable

**Impact:** CSRF protection bypass enabling administrative delete and configuration actions against affected PHP deployments

## Remote code execution via JScript injection in OnDeliveryFailed using attacker-controlled SMTP error text

**Severity:** medium

**Location:** hmailserver/source/Server/Common/Scripting/Events.cpp

**Attacker:** Remote SMTP server returning bounce text to hMailServer during outbound delivery

**Controlled input:** SMTP error response text in sErrorMessage

**Attack path:** JScript branch of FireOnDeliveryFailed uses flawed quote escaping without backslash neutralization

**Impact:** Remote code execution as hMailServer service account when JScript scripting is enabled

## Remote code execution via JScript injection in OnExternalAccountDownload using attacker-controlled POP3 UID

**Severity:** medium

**Location:** hmailserver/source/Server/Common/Scripting/Events.cpp

**Attacker:** Malicious remote POP3 server configured as a fetch account

**Controlled input:** POP3 UIDL value in sRemoteUID

**Attack path:** JScript branch of FireOnExternalAccountDownload uses Replace quote without backslash escaping

**Impact:** Remote code execution as hMailServer service account when JScript scripting is enabled

## State-changing WebAdmin operations use GET with CSRF token in URL

**Severity:** medium

**Location:** hmailserver/source/WebAdmin/hm_domains.php

**Attacker:** Remote attacker who obtains a victim admin CSRF token from Referer, logs, or browser history

**Controlled input:** csrftoken query parameter on background_*_save delete links triggered via GET

**Attack path:** index.php validates CSRF for background pages on GET; destructive delete links embed the token in the URL and rely only on JavaScript confirm()

**Impact:** Cross-site request forgery against logged-in administrators enabling domain, account, route, and rule deletion

## WebAdmin SSRF via antivirus and anti-spam test AJAX endpoints

**Severity:** medium

**Location:** hmailserver/source/WebAdmin/background_ajax_virustest.php

**Attacker:** Server administrator with WebAdmin session or CSRF against logged-in admin

**Controlled input:** Hostname and Port on ClamAV test or SpamAssassin test AJAX requests

**Attack path:** ADMIN_SERVER-gated AJAX handlers pass attacker Hostname and Port to TestClamAVScanner initiating outbound TCP from mail server

**Impact:** Internal network reconnaissance and blind SSRF to cloud metadata and internal services from hMailServer host

## WebAdmin SpamAssassin connection-test SSRF

**Severity:** medium

**Location:** hmailserver/source/WebAdmin/background_ajax_spamassassintest.php

**Attacker:** Authenticated WebAdmin server administrator or attacker chaining session or CSRF issues

**Controlled input:** Hostname and Port parameters on SpamAssassin test AJAX requests

**Attack path:** background_ajax_spamassassintest.php calls TestSpamAssassinConnection which resolves attacker hostname and opens outbound TCP from the mail server host

**Impact:** Internal network reconnaissance and blind SSRF to cloud metadata and internal services from hMailServer host

## WebAdmin session fixation allows pre-auth session hijacking and full administrative takeover

**Severity:** medium

**Location:** hmailserver/source/WebAdmin/background_login.php

**Attacker:** Remote attacker delivering crafted PHPSESSID to administrator before login

**Controlled input:** PHPSESSID presented to victim before authentication

**Attack path:** Login sets session_loggedin and stores cleartext password in session without session_regenerate_id; attacker reuses same session ID after victim authenticates

**Impact:** Full WebAdmin and COM-level mail server administration without knowing admin password

## WebAdmin stores cleartext mailbox passwords in PHP sessions

**Severity:** medium

**Location:** hmailserver/source/WebAdmin/background_login.php

**Attacker:** Attacker with read access to PHP session storage or who hijacks a session

**Controlled input:** Victim administrator password entered at login

**Attack path:** background_login.php stores session_password and initialize.php re-authenticates to COM on every request using the stored cleartext password

**Impact:** Permanent credential disclosure beyond session impersonation when session files, backups, or shared hosting session paths leak

## IMAP RENAME omits destination-parent Create ACL check on public folders

**Severity:** medium

**Location:** hmailserver/source/Server/IMAP/IMAPCommandRename.cpp

**Attacker:** Authenticated IMAP user with DeleteMailbox on a shared public subfolder but without Create permission on the destination parent

**Controlled input:** RENAME old-public-path new-public-path moving a folder under a different public parent

**Attack path:** ConfirmPossibleToRename checks only PermissionDeleteMailbox on the source folder; unlike CREATE which requires PermissionCreate on the destination parent in ConfirmPossibleToCreate, RENAME adds the folder to pNewParentFolder without any Create ACL check

**Impact:** Unauthorized reorganization of shared public folder hierarchy bypassing IMAP ACL Create restrictions when UseIMAPACL is enabled

## IMAP APPEND quota and size-limit bypass via negative literal integer overflow

**Severity:** medium

**Location:** hmailserver/source/Server/IMAP/IMAPCommandAppend.cpp

**Attacker:** Authenticated IMAP user

**Controlled input:** Negative literal size in APPEND command such as APPEND INBOX {-1}

**Attack path:** atoi returns -1 stored in size_t bytes_left_to_receive_ wrapping to SIZE_MAX; adding 2 overflows to 1 bypassing max-message-size and quota checks; ParseBinary completes after first buffer

**Impact:** Storage of messages far exceeding configured quotas and maximum message size enabling disk exhaustion

## Hardcoded BlowFish key enables trivial decryption of stored mailbox passwords

**Severity:** high

**Location:** hmailserver/source/Server/Common/Util/BlowFish.cpp

**Attacker:** Anyone with read access to the hMailServer database or backup files

**Controlled input:** BlowFish-encrypted password fields in database tables

**Attack path:** BlowFishEncryptor initializes with compile-time NOT_SECRET_KYE (THIS_KEY_IS_NOT_SECRET); Crypt::DeCrypt reverses stored ciphertext without per-deployment secret

**Impact:** Mass mailbox and admin password recovery from any database leak

## SpamAssassin client trusts unbounded Content-Length from remote spamd enabling disk exhaustion *New in 2026-07-03 scheduled review*

**Severity:** high

**Location:** hmailserver/source/Server/Common/AntiSpam/SpamAssassin/SpamAssassinClient.cpp

**Attacker:** Malicious or compromised SpamAssassin daemon configured as anti-spam backend

**Controlled input:** Content-length header in SPAMD/1.1 response with arbitrarily large integer value

**Attack path:** ParseFirstBuffer_ parses Content-length without upper bound; ParseData keeps EnqueueRead until spam_dsize_ bytes are written to temp result file

**Impact:** Disk exhaustion on hMailServer host during spam scanning of inbound mail
