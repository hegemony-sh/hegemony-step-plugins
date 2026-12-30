# Changelog

## 0.73.1 (2026-12-30)

### Dependencies

- hegemony-step-sdk 1.6.1
- hegemony-transport-netmiko 0.73.1


## 0.72.0 (2026-12-17)

### Dependencies

- hegemony-transport-netmiko 0.72.0


## 0.69.1 (2026-12-16)

### Bug fixes

- refuse cmd.exe lines with template values on Windows (9fe8838c)

### Dependencies

- hegemony-step-sdk 1.6.0
- hegemony-transport-netmiko 0.69.1


## 0.69.0 (2026-12-15)

### Features

- run shell steps on Windows hosts reached over WinRM (c2f3e950)

### Dependencies

- hegemony-step-sdk 1.5.1
- hegemony-transport-netmiko 0.69.0


## 0.66.1 (2026-12-13)

### Bug fixes

- fail a refused EOS diff instead of reading it as no change (bc0f1861)


## 0.66.0 (2026-12-13)

### Dependencies

- hegemony-step-sdk 1.5.0
- hegemony-transport-netmiko 0.66.0


## 0.65.0 (2026-12-13)

### Features

- add NAPALM sessions, the napalm transport and napalm steps (64d81261)

### Bug fixes

- keep IOS file prompt cleanup right through confirmed commits (3e08ccf3)
- mask a cleartext enable password and find NAPALM's templates (71c5afae)
- keep the session's file prompt quiet out of IOS saves, cap the IOS timer (06de74ab)
- keep IOS file prompt, check refused commands, hide escaped commands in timeouts (81c5f799)
- treat an IOS pending-commit state it cannot read as unknown (a21f2b52)
- confirm on the device that a pending commit was cancelled (1f3d4ef4)
- report the cancellation when a cancelled driver call then fails (c35315ce)
- cancel a pending confirmed commit without NAPALM's rollback fallback (0adf0a97)
- address the CodeRabbit review of the napalm steps (58cae10d)
- keep IOS candidates in the secured session and getters free of secrets (f402ca87)

### Dependencies

- hegemony-step-sdk 1.4.0
- hegemony-transport-netmiko 0.65.0
