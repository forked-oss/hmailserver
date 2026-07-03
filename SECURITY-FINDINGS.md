# Application Security Review — hmailserver

**Scan commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`  
**Review date:** 2026-07-03 (PST)

No new findings this scan.

## Active findings inventory

| Severity | Location | Title |
|----------|----------|-------|
| unspecified | hmailserver/source/Server/COM/COMAuthentication.cpp | Unauthenticated COM server-admin when administrator password is unset |
| critical | hmailserver/source/Server/Common/Scripting/Events.cpp | Remote code execution via VBScript injection in OnClientValidatePassword when server scripting is enabled |
| high | hmailserver/source/Server/Common/Scripting/Events.cpp | Remote code execution via VBScript injection in OnDeliveryFailed using attacker-controlled SMTP error text |
| medium | hmailserver/source/WebAdmin/background_login.php | WebAdmin session fixation allows pre-auth session hijacking and full administrative takeover |
| high | hmailserver/source/Server/Common/Scripting/Events.cpp | Remote code execution via JScript injection in OnClientValidatePassword when server scripting uses JScript |
| medium | hmailserver/source/Server/Common/Scripting/Events.cpp | Remote code execution via JScript injection in OnDeliveryFailed using attacker-controlled SMTP error text |
| medium | hmailserver/source/Server/Common/Scripting/Events.cpp | Remote code execution via JScript injection in OnExternalAccountDownload using attacker-controlled POP3 UID |
| high | hmailserver/source/Server/Common/AntiVirus/ClamAVVirusScanner.cpp | ClamAV INSTREAM protocol corruption causing silent antivirus bypass |
| high | hmailserver/source/Server/SMTP/SMTPConnection.cpp | Unauthenticated SMTP ETRN releases held outbound mail for configured routes |
| medium | hmailserver/source/WebAdmin/background_login.php | WebAdmin stores cleartext mailbox passwords in PHP sessions |
| medium | hmailserver/source/WebAdmin/hm_domains.php | State-changing WebAdmin operations use GET with CSRF token in URL |
| medium | hmailserver/source/Server/COM/InterfaceAccount.cpp | COM ValidatePassword bypasses SMTP/IMAP/POP3 auto-ban brute-force protection |
| medium | hmailserver/source/WebAdmin/include/functions.php | Predictable WebAdmin CSRF tokens when OpenSSL extension is unavailable |
| high | hmailserver/source/Server/Common/AntiVirus/CustomVirusScanner.cpp | Remote code execution via unsanitized custom antivirus scanner command line |
| medium | hmailserver/source/WebAdmin/background_ajax_virustest.php | WebAdmin SSRF via antivirus and anti-spam test AJAX endpoints |
| high | hmailserver/source/Server/SMTP/RuleApplier.cpp | Rule-action ScriptFunction script injection via COM bypassing WebAdmin restrictions |
| medium | hmailserver/source/Server/COM/InterfaceDomain.cpp | COM API bypasses WebAdmin rule-editing policy and privileged rule actions |
| medium | hmailserver/source/WebAdmin/background_ajax_spamassassintest.php | WebAdmin SpamAssassin connection-test SSRF |
| medium | hmailserver/source/Server/IMAP/IMAPCommandRename.cpp | IMAP RENAME omits destination-parent Create ACL check on public folders |
| medium | hmailserver/source/Server/IMAP/IMAPCommandAppend.cpp | IMAP APPEND quota and size-limit bypass via negative literal integer overflow |
| high | hmailserver/source/Server/Common/Util/BlowFish.cpp | Hardcoded BlowFish key enables trivial decryption of stored mailbox passwords |

Findings tracked in automation memory (`hmailserver---flagged-vulnerabilities-1.json`).
