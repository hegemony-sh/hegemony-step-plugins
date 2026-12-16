# Changelog

## 0.69.1 (2026-12-16)

### Bug fixes

- refuse cmd.exe lines with template values on Windows (9fe8838c)

### Dependencies

- hegemony-step-sdk 1.6.0


## 0.66.1 (2026-12-13)

### Bug fixes

- leave a change that goes pending just before the commit alone (923ff03d)
- leave another pending confirmed change alone (3e66d54a)
- fail a refused EOS diff instead of reading it as no change (bc0f1861)


## 0.66.0 (2026-12-13)

### Dependencies

- hegemony-step-sdk 1.5.0


## 0.65.0 (2026-12-13)

### Features

- add NAPALM sessions, the napalm transport and napalm steps (64d81261)

### Bug fixes

- recover a failed timed commit and count only changes that stay (6e7aea97)
- keep the session's file prompt quiet out of IOS saves, cap the IOS timer (06de74ab)
- keep IOS file prompt, check refused commands, hide escaped commands in timeouts (81c5f799)
- cancel a pending confirmed commit without NAPALM's rollback fallback (0adf0a97)
- address the CodeRabbit review of the napalm steps (58cae10d)
- keep IOS candidates in the secured session and getters free of secrets (f402ca87)

### Dependencies

- hegemony-step-sdk 1.4.0
