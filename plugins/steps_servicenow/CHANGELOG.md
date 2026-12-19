# Changelog

## 0.73.0 (2026-12-19)

### Features

- group step settings and say what an empty box means (13cae1ef)

### Bug fixes

- name the empty failure list, not the only way a wait fails (b3115838)

### Dependencies

- hegemony-steps-http 0.73.0


## 0.72.0 (2026-12-17)

### Dependencies

- hegemony-steps-http 0.72.0


## 0.69.1 (2026-12-16)

### Bug fixes

- refuse cmd.exe lines with template values on Windows (9fe8838c)

### Dependencies

- hegemony-step-sdk 1.6.0
- hegemony-steps-http 0.69.1


## 0.66.0 (2026-12-13)

### Features

- read file-repository run sources, copied or linked (81b94de3)

### Dependencies

- hegemony-step-sdk 1.5.0
- hegemony-steps-http 0.66.0


## 0.65.0 (2026-12-13)

### Dependencies

- hegemony-step-sdk 1.4.0
- hegemony-steps-http 0.65.0


## 0.63.0 (2026-12-13)

### Features

- read Git run sources the platform pins (664cb67f)

### Dependencies

- hegemony-step-sdk 1.3.0
- hegemony-steps-http 0.63.0


## 0.62.1 (2026-12-13)

### Bug fixes

- name a shared change number and prefer the sys_id (4698ec20)


## 0.62.0 (2026-12-12)

### Features

- add ServiceNow change steps and approval provider (c666b119)

### Bug fixes

- bound wait reads and match patterns in full (cad01e0c)
- prefer state values and guard state-verdict actors (66ff1161)
- close gaps found in review (ff4d7bb0)
- let a fail list win over an until list in wait (658ed899)
