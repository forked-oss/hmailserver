# Application Security Review Findings

Commit scanned: `1909af082da83d608c2cffb98f6f33caaff4a65d`

## 1. High: Unauthenticated COM server-admin when administrator password is unset

- Severity: High
- Primary location: `hmailserver/source/Server/COM/COMAuthentication.cpp`
- Attacker: Any local or remote client that can reach the hMailServer COM API when the administrator password has not been configured.
- Controlled input: COM connection without calling `Authenticate()`, or `Authenticate("administrator", "")` on a fresh install.
- Attack path: `AttempAnonymousAuthentication()` grants `Account::ServerAdmin` when `GetAdministratorPassword()` is empty; `Authenticate()` also accepts empty administrator password on first install/upgrade.
- Impact: Full server administration over COM including account, domain, routing, and anti-abuse configuration without credentials.
- Remediation: Require explicit administrator password setup before accepting COM connections; remove anonymous server-admin fallback.
