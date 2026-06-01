# Application Security Review (2026-06-01)

Commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`

## Findings

### HIGH: Script injection via SMTP/IMAP/POP3 password in OnClientValidatePassword

| Field | Detail |
|-------|--------|
| **Location** | `hmailserver/source/Server/Common/Scripting/Events.cpp` |
| **Attacker** | Remote mail client authenticating to SMTP, IMAP, or POP3 |
| **Controlled input** | Password supplied to AUTH/LOGIN/PASS |
| **Attack path** | When `UseScriptServer` and `OnClientValidatePassword` are enabled, the password is embedded into `sEventCaller` as a string literal with only quote escaping (`Events.cpp:63-73`). Payloads such as `test"); CreateObject("WScript.Shell").Run "cmd"` break out of the literal. `ScriptServer::FireEvent()` concatenates and executes the script (`ScriptServer.cpp:300-303`). |
| **Impact** | Arbitrary VBScript/JScript execution as the hMailServer Windows service account |
| **Remediation** | Pass the password via a script property or parameterized invocation instead of string concatenation; reject passwords containing script metacharacters as a defense-in-depth measure |
