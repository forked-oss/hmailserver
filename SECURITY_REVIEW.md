# Application Security Review

Commit: `1909af082da83d608c2cffb98f6f33caaff4a65d`

## New Finding (2026-06-27)

### IMAP APPEND quota and size-limit bypass via negative literal integer overflow (Medium)

- **Location:** `hmailserver/source/Server/IMAP/IMAPCommandAppend.cpp`
- **Attacker:** Authenticated IMAP user
- **Controlled input:** Negative literal size in APPEND command such as `APPEND INBOX {-1}`
- **Attack path:** `atoi("-1")` returns -1, which wraps to `SIZE_MAX` when stored in `size_t bytes_left_to_receive_`. Adding 2 overflows back to 1, bypassing max-message-size and quota checks that divide by 1024 or call `SpaceAvailable(1)`. `ParseBinary()` completes the append after the first received buffer because any buffer size is `>= 1`.
- **Impact:** Storage of messages far exceeding configured quotas and maximum message size, enabling disk exhaustion
- **Remediation:** Parse literal sizes with strict unsigned validation and reject negative or non-numeric values before assignment
