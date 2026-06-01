# Application Security Review

**Branch:** `cursor/application-security-review-8f44`  
**Commit:** `1909af082da83d608c2cffb98f6f33caaff4a65d`  
**Reviewed:** 2026-06-01

## Findings

### [CRITICAL] COM grants ServerAdmin when AdministratorPassword is empty

| Field | Detail |
|-------|--------|
| **Location** | `hmailserver/source/Server/COM/COMAuthentication.cpp` |
| **Attacker** | Remote or local client that can reach the hMailServer COM/DCOM endpoint |
| **Controlled input** | Empty `[Security] AdministratorPassword` in hMailServer.ini |
| **Attack path** | `AttempAnonymousAuthentication()` grants `Account::ServerAdmin` when the INI password is empty. Every `InterfaceApplication` connection invokes this. Admin COM methods (e.g. `Database.ExecuteSQL`) succeed without `Authenticate()`. |
| **Impact** | Full mail-server and database administrative compromise without credentials. |
| **Remediation** | Reject COM calls unless `Authenticate()` succeeds; never auto-elevate on empty password in production; harden DCOM/RPC exposure. |

### [HIGH] Event-handler script injection via OnClientValidatePassword password argument

| Field | Detail |
|-------|--------|
| **Location** | `hmailserver/source/Server/Common/Scripting/Events.cpp` |
| **Attacker** | Remote SMTP/IMAP/POP3 client authenticating to an account |
| **Controlled input** | Password supplied during AUTH/LOGIN when `usescriptserver=1` and `OnClientValidatePassword` handler is defined |
| **Attack path** | `FireOnClientValidatePassword` embeds the password into dynamically built JScript/VBScript with only quote escaping (no newline neutralization). Payload breaks out of the string literal; `Result.Value == 0` forces authentication success in `PasswordValidator.cpp`. |
| **Impact** | Authentication bypass and arbitrary script execution in the hMailServer service context. |
| **Remediation** | Never interpolate user input into script source; pass credentials via typed script invocation parameters. |
