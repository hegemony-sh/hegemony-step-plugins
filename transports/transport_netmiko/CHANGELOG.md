# Changelog

## 0.73.1 (2026-12-30)

### Dependencies

- hegemony-step-sdk 1.6.1
- hegemony-transport-support 0.73.1


## 0.72.0 (2026-12-17)

### Bug fixes

- fail a command that Nokia SR Linux refuses (2ce5c650)

### Dependencies

- hegemony-transport-support 0.72.0


## 0.69.1 (2026-12-16)

### Bug fixes

- refuse cmd.exe lines with template values on Windows (9fe8838c)

### Dependencies

- hegemony-step-sdk 1.6.0
- hegemony-transport-support 0.69.1


## 0.69.0 (2026-12-15)

### Features

- run shell steps on Windows hosts reached over WinRM (c2f3e950)

### Dependencies

- hegemony-step-sdk 1.5.1
- hegemony-transport-support 0.69.0


## 0.66.0 (2026-12-13)

### Features

- read file-repository run sources, copied or linked (81b94de3)

### Dependencies

- hegemony-step-sdk 1.5.0
- hegemony-transport-support 0.66.0


## 0.65.0 (2026-12-13)

### Features

- add NAPALM sessions, the napalm transport and napalm steps (64d81261)

### Dependencies

- hegemony-step-sdk 1.4.0
- hegemony-transport-support 0.65.0


## 0.63.0 (2026-12-13)

### Features

- read Git run sources the platform pins (664cb67f)

### Dependencies

- hegemony-step-sdk 1.3.0
- hegemony-transport-support 0.63.0


## 0.61.1 (2026-12-11)

### Bug fixes

- ask the host for a trusted key's type first (69eebcb6)
- let validate_config see the node's kind and options (bb89327c)
- accept any trusted jump-host key; close and report a refused SCP connection (f402386c)
- keep every trusted host key of one type, as the login does (38fd7ee9)
- hold netmiko's SCP connection to the login's host keys and jump host (2ab45376)

### Dependencies

- hegemony-step-sdk 1.2.1
- hegemony-transport-support 0.61.1


## 0.60.0 (2026-12-11)

### Features

- let the approval watch report checks through run access (2ba08f54)

### Dependencies

- hegemony-step-sdk 1.2.0
- hegemony-transport-support 0.60.0
