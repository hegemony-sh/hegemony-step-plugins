# Changelog

## 1.6.1 (2026-12-30, Release v0.73.1)

### Other changes

- bump hegemony-step-sdk to 1.6.1 for the uv_build change (989c9bbf)
- require uv_build 0.13 so sdists use the pax tar format (10616c86)


## 1.6.0 (2026-12-16, Release v0.69.1)

### Bug fixes

- refuse cmd.exe lines with template values on Windows (9fe8838c)


## 1.5.1 (2026-12-15, Release v0.69.0)

### Features

- run shell steps on Windows hosts reached over WinRM (c2f3e950)


## 1.5.0 (2026-12-13, Release v0.66.0)

### Features

- read file-repository run sources, copied or linked (81b94de3)

### Other changes

- bump hegemony-step-sdk to 1.5.0 for file-repository sources (bc04ec77)


## 1.4.0 (2026-12-13, Release v0.65.0)

### Features

- add NAPALM sessions, the napalm transport and napalm steps (64d81261)

### Bug fixes

- cancel a pending confirmed commit without NAPALM's rollback fallback (0adf0a97)
- keep IOS candidates in the secured session and getters free of secrets (f402ca87)

### Other changes

- bump hegemony-step-sdk to 1.4.0 for NapalmSession (97792f9c)
- bump hegemony-step-sdk to 1.3.0 for NapalmSession (e388b169)


## 1.3.0 (2026-12-13, Release v0.63.0)

### Features

- read Git run sources the platform pins (664cb67f)

### Bug fixes

- copy only each source's tree and match pinned paths (d0898a0e)
- keep Git sources off the step's own paths and links (82070665)


## 1.2.1 (2026-12-11, Release v0.61.1)

### Bug fixes

- let validate_config see the node's kind and options (bb89327c)


## 1.2.0 (2026-12-11, Release v0.60.0)

### Features

- let the approval watch report checks through run access (2ba08f54)
- add approval providers and the approval watch step (4eb040a2)

### Bug fixes

- harden approval provider loading and check reports (36dfc184)
