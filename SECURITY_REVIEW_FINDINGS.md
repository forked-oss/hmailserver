# Application Security Review Findings

Commit scanned: `1909af082da83d608c2cffb98f6f33caaff4a65d`

## 1. High: Unauthenticated COM server-admin when administrator password is unset

- Severity: High
- Primary location: `hmailserver/source/Server/COM/COMAuthentication.cpp`
- Attacker: Local or remote client that can reach the hMailServer COM endpoint when the administrator password is empty.
- Controlled input: COM authentication credentials (empty administrator password).
- Attack path: `COMAuthentication` grants server-admin access when the configured administrator password is unset.
- Impact: Full server administration via COM API without authentication.
- Remediation: Require a non-empty administrator password before exposing COM admin operations.

## 2. High: Remote code execution via script injection in OnClientValidatePassword event handler

- Severity: High
- Primary location: `hmailserver/source/Server/Common/Scripting/Events.cpp`
- Attacker: Remote mail client (SMTP AUTH, IMAP LOGIN, POP3 USER/PASS) with knowledge of a valid account name.
- Controlled input: Password supplied during authentication.
- Attack path: When `UseScriptServer` is enabled and `OnClientValidatePassword` exists in event handlers, `PasswordValidator::ValidatePassword` calls `Events::FireOnClientValidatePassword`, which embeds the password into dynamically generated VBScript/JScript via insufficient escaping and executes it via `ScriptServer::FireEvent` (`Call OnClientValidatePassword(...)` / appended statement).
- Impact: Remote code execution as the hMailServer Windows service account on deployments with scripting and custom password validation enabled.
- Remediation: Pass the password as a script parameter through a safe invocation API instead of string concatenation; sandbox Active Scripting objects.
- Prerequisite: Event scripting enabled and `OnClientValidatePassword` handler present in `EventHandlers.vbs` / `.js`.
