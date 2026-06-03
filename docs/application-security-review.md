# Application Security Review

Commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [High] Unauthenticated COM server-admin when administrator password is unset

- **Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`
- **Attacker:** Local client connecting to COM API
- **Controlled input:** Empty administrator password configuration
- **Attack path:** COM authentication allows server-admin without password
- **Impact:** Full mail server configuration
- **Remediation:** Require password before exposing COM admin

### 2. [High] VBScript injection in OnClientValidatePassword via authentication password

- **Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`
- **Attacker:** Remote SMTP/IMAP/POP3 client when scripting enabled
- **Controlled input:** Password with VBScript breakout payload
- **Attack path:** FireOnClientValidatePassword builds script string with insufficient escaping; ScriptServer executes
- **Impact:** RCE as service account
- **Remediation:** Use parameterized script invocation or disable string concat
