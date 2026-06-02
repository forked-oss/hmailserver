# Application Security Review Findings

Commit scanned: `1909af082da83d608c2cffb98f6f33caaff4a65d`

## 1. High: Script injection via mail authentication password in OnClientValidatePassword

- Severity: High
- Primary location: `hmailserver/source/Server/Common/Scripting/Events.cpp`
- Attacker: Unauthenticated remote user on SMTP, IMAP, or POP3 when event scripting is enabled.
- Controlled input: Password supplied during login (AUTH PLAIN / LOGIN / PASS).
- Attack path: `PasswordValidator::ValidatePassword` calls `Events::FireOnClientValidatePassword` with the password embedded into executable script source with insufficient escaping (only `"` doubled for VBScript, only `'` escaped for JScript). `ScriptServer::FireEvent` appends the call and runs it via `IActiveScript`.
- Impact: Arbitrary code execution on the mail server as the hMailServer Windows service account.
- Remediation: Pass event parameters through script engine APIs instead of string concatenation; use parameterized ActiveScript invocation.

## 2. High: Remote code execution via OnDeliveryFailed event script injection (JScript)

- Severity: High
- Primary location: `hmailserver/source/Server/Common/Scripting/Events.cpp`
- Attacker: Authenticated SMTP user permitted to relay to external domains.
- Controlled input: SMTP error text returned by a recipient MX the attacker controls (`Remote server replied:` field).
- Attack path: Outbound delivery stores remote SMTP replies in `MessageRecipient::error_message`. On failure, `Events::FireOnDeliveryFailed` embeds the error message into JScript with only `'` escaped—not `\`. A crafted reply breaks out of the string literal and executes attacker code.
- Impact: Remote code execution on the mail server without knowing any mailbox password.
- Remediation: Escape backslashes and all control characters; avoid embedding untrusted data in script source strings.

## 3. High: COM API full administrator access when administrator password is unset

- Severity: High
- Primary location: `hmailserver/source/Server/COM/COMAuthentication.cpp`
- Attacker: Any principal that can instantiate the hMailServer COM object locally or via remotely exposed DCOM.
- Controlled input: None (automatic on object creation).
- Attack path: When administrator password in `hMailServer.ini` is empty, `AttempAnonymousAuthentication()` grants a synthetic `Account` with `Account::ServerAdmin` at COM object construction. Privileged methods such as `ExecuteSQL` require ServerAdmin and are automatically satisfied.
- Impact: Complete mail-server compromise—arbitrary SQL, account/domain manipulation, service control.
- Remediation: Require explicit authentication before granting ServerAdmin; remove anonymous admin grant even during upgrade windows.
