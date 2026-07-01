# Security Review — 2026-07-01

Commit scanned: `1909af082da83d608c2cffb98f6f33caaff4a65d`

**Findings:** 21 (no new findings in this scan)

## All tracked findings

- **High:** Unauthenticated COM server-admin when administrator password is unset
- **High:** Remote code execution via VBScript injection in OnClientValidatePassword when server scripting is enabled
- **High:** Remote code execution via VBScript injection in OnDeliveryFailed using attacker-controlled SMTP error text
- **High:** WebAdmin session fixation allows pre-auth session hijacking and full administrative takeover
- **High:** Remote code execution via JScript injection in OnClientValidatePassword when server scripting uses JScript
- **High:** Remote code execution via JScript injection in OnDeliveryFailed using attacker-controlled SMTP error text
- **High:** Remote code execution via JScript injection in OnExternalAccountDownload using attacker-controlled POP3 UID
- **High:** ClamAV INSTREAM protocol corruption causing silent antivirus bypass
- **High:** Unauthenticated SMTP ETRN releases held outbound mail for configured routes
- **High:** WebAdmin stores cleartext mailbox passwords in PHP sessions
- **Medium:** State-changing WebAdmin operations use GET with CSRF token in URL
- **High:** COM ValidatePassword bypasses SMTP/IMAP/POP3 auto-ban brute-force protection
- **Medium:** Predictable WebAdmin CSRF tokens when OpenSSL extension is unavailable
- **High:** Remote code execution via unsanitized custom antivirus scanner command line
- **High:** WebAdmin SSRF via antivirus and anti-spam test AJAX endpoints
- **High:** Rule-action ScriptFunction script injection via COM bypassing WebAdmin restrictions
- **Medium:** COM API bypasses WebAdmin rule-editing policy and privileged rule actions
- **High:** WebAdmin SpamAssassin connection-test SSRF
- **Medium:** IMAP RENAME omits destination-parent Create ACL check on public folders
- **Medium:** IMAP APPEND quota and size-limit bypass via negative literal integer overflow
- **High:** Hardcoded BlowFish key enables trivial decryption of stored mailbox passwords
