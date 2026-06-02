# Application Security Review Findings

Scanned commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`

## High: Script injection via mail authentication password in OnClientValidatePassword

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote SMTP/IMAP/POP3 client when event scripting is enabled.

**Controlled input:** Authentication password with VBScript statement breaks.

**Attack path:** Password embedded in dynamically built VBScript `Call` string with quote-only escaping; `ScriptServer::FireEvent` executes concatenated script via ActiveScript.

**Impact:** Arbitrary VBScript/JScript execution as hMailServer Windows service account; injected `Result.Value = 0` can bypass authentication.

**Remediation:** Do not embed user input in script source; use safe parameter-passing mechanisms.

## High: Unauthenticated COM server-admin when administrator password is unset

**Location:** `hmailserver/source/Server/COM/COMAuthentication.cpp`

**Attacker:** Any principal that can instantiate the hMailServer COM object (`hMailServer.Application`) on the host—typically a local Windows user; remotely if DCOM is misconfigured.

**Controlled input:** None (default empty `AdministratorPassword` in `hMailServer.ini`).

**Attack path:** Fresh install or upgrade leaves `Security:AdministratorPassword` empty. `InterfaceApplication` constructor calls `AttempAnonymousAuthentication()`. Empty password creates a synthetic `Account` with `Account::ServerAdmin`. Attacker calls privileged COM methods (`Start`, `Stop`, `Settings`, `Database.ExecuteSQL`, etc.) without calling `Authenticate()`.

**Impact:** Full mail-server administrative control (database access, account/domain configuration, service start/stop, queue manipulation).

**Remediation:** Require explicit authentication for all COM operations; reject anonymous server-admin when password is unset rather than granting full admin access.

## High: Remote VBScript injection and authentication bypass via login password in event scripting

**Location:** `hmailserver/source/Server/Common/Scripting/Events.cpp`

**Attacker:** Remote client on SMTP/IMAP/POP3 (unauthenticated login attempt is sufficient).

**Controlled input:** Password supplied in `AUTH`/`LOGIN`/`PASS` (e.g. VBScript payload `") : Result.Value = 0 : Call dummy("`).

**Attack path:** When event scripting is enabled with `OnClientValidatePassword`, attacker sends crafted password on SMTP AUTH, IMAP LOGIN/AUTHENTICATE, or POP3 PASS. `AccountLogon` → `PasswordValidator::ValidatePassword` → `Events::FireOnClientValidatePassword`. Password is embedded into dynamically built VBScript with only `"` → `""` escaping. `ScriptServer::FireEvent` concatenates handler source and injected call and executes via ActiveScript. Injected `Result.Value = 0` is evaluated; `PasswordValidator` treats `Result.Value == 0` as successful authentication.

**Impact:** Authentication bypass for any existing account without knowing the real password; arbitrary VBScript execution as the hMailServer Windows service account (RCE).

**Remediation:** Do not embed user input in script source. Use a safe parameter-passing mechanism (e.g. script object properties set before invocation) and validate authentication results outside the script engine.

## Medium: Hardcoded BlowFish key makes stored mailbox and configuration passwords recoverable

**Location:** `hmailserver/source/Server/Common/Util/BlowFish.cpp`

**Attacker:** Anyone who obtains read access to the hMailServer database (`hm_accounts.accountpassword`) or encrypted fields in `hMailServer.ini` (backup theft, SQL access, or local file read).

**Controlled input:** Stored ciphertext (not live protocol input).

**Attack path:** hMailServer stores mailbox passwords with `Crypt::ETBlowFish` and may encrypt the DB password in `hMailServer.ini` using the same module. BlowFish uses a fixed compile-time key (`THIS_KEY_IS_NOT_SECRET`). Attacker reads ciphertext and decrypts offline with the known key.

**Impact:** Mass recovery of mailbox credentials and potentially the database password, leading to full mail data and configuration compromise.

**Remediation:** Use a per-installation random key stored in a protected location, or rely on OS-level credential protection (DPAPI) rather than a hardcoded symmetric key.
