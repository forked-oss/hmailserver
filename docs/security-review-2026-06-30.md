# Security Review — 2026-06-30

Commit scanned: `1909af082da83d608c2cffb98f6f33caaff4a65d`

## New findings (this scan)

### High: Hardcoded BlowFish key enables trivial decryption of stored mailbox passwords

- **Location:** `hmailserver/source/Server/Common/Util/BlowFish.cpp`
- **Attacker:** Anyone with read access to the hMailServer database or backup files
- **Attack path:** `BlowFishEncryptor` initializes with compile-time `NOT_SECRET_KYE` (`THIS_KEY_IS_NOT_SECRET`); `Crypt::DeCrypt` reverses stored ciphertext without per-deployment secret
- **Impact:** Mass mailbox and admin password recovery from any database leak
- **Remediation:** Use per-installation random keys (stored securely), migrate existing BlowFish-encrypted passwords, deprecate BlowFish encryption mode

## Previously reported findings (21 total in tracker)

Includes scripting injection RCE, WebAdmin session fixation/CSRF, ClamAV bypass, SMTP ETRN abuse, IMAP ACL/quota bypasses, and COM API policy bypasses.
