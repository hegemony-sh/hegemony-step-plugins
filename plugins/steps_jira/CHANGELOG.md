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


## 0.61.1 (2026-12-11)

### Bug fixes

- let a templated decision option pass the check at commit (c48d04d3)
- refuse a decision node whose statuses pick no option (55cd83e9)


## 0.60.0 (2026-12-11)

### Features

- add Jira issue steps and a Jira approval provider (c5039564)

### Bug fixes

- never reject a decision node; it takes only an option (128c9102)
- refuse keyless search hits and say when fields are too large (08d824a4)
- refuse unclear search answers and cap failure evidence (fbdb1997)
- search older changelog pages for who decided (85567bab)

### Dependencies

- hegemony-step-sdk 1.2.0
- hegemony-steps-http 0.60.0
