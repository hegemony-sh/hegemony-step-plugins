# Changelog

## 0.73.1 (2026-12-30)

### Bug fixes

- raise grpc-gateway to v2.29.0 in the OpenTofu 1.12 image (0128385f)


## 0.73.0 (2026-12-19)

### Features

- group step settings and say what an empty box means (13cae1ef)

### Dependencies

- hegemony-steps-container 0.73.0


## 0.72.0 (2026-12-17)

### Bug fixes

- raise golang.org/x/mod to v0.42.0 for x/text v0.44.0 (f43fe74a)
- raise golang.org/x/crypto and x/text for x/net v0.64.0 (ab29a51a)
- build OpenTofu with Go 1.26.12/1.27.5 and golang.org/x/net v0.64.0 (3fe78293)

### Dependencies

- hegemony-steps-container 0.72.0


## 0.69.1 (2026-12-16)

### Bug fixes

- refuse cmd.exe lines with template values on Windows (9fe8838c)

### Dependencies

- hegemony-step-sdk 1.6.0
- hegemony-steps-container 0.69.1


## 0.68.0 (2026-12-14)

### Features

- keep the JSON plan for checks before apply (2608f4e6)

### Dependencies

- hegemony-steps-container 0.68.0


## 0.67.0 (2026-12-14)

### Features

- templated state names, private Git modules and org CAs (be1439c9)

### Bug fixes

- hold Git SSH keys until host keys come from the organization (77fee7aa)
- address review of the Git logins, CAs and Galaxy tokens (b4456d82)
- drop the Git logins once init has fetched the modules (2dc6c1b5)

### Dependencies

- hegemony-steps-container 0.67.0


## 0.66.2 (2026-12-13)

### Dependencies

- hegemony-steps-container 0.66.2


## 0.66.0 (2026-12-13)

### Features

- take file-repository sources, by copy or by link (2a5cdf20)
- read file-repository run sources, copied or linked (81b94de3)

### Dependencies

- hegemony-step-sdk 1.5.0
- hegemony-steps-container 0.66.0


## 0.65.0 (2026-12-13)

### Features

- add NAPALM sessions, the napalm transport and napalm steps (64d81261)

### Dependencies

- hegemony-step-sdk 1.4.0
- hegemony-steps-container 0.65.0


## 0.64.0 (2026-12-13)

### Dependencies

- hegemony-steps-container 0.64.0


## 0.63.0 (2026-12-13)

### Features

- mount Git sources in container, Ansible and tf steps (4ed8e70e)
- read Git run sources the platform pins (664cb67f)

### Dependencies

- hegemony-step-sdk 1.3.0
- hegemony-steps-container 0.63.0


## 0.62.2 (2026-12-13)

### Bug fixes

- raise klauspost/compress to 1.20.2 in the OpenTofu runner (b2e4e990)


## 0.61.0 (2026-12-11)

### Dependencies

- hegemony-steps-container 0.61.0


## 0.60.0 (2026-12-11)

### Features

- let the approval watch report checks through run access (2ba08f54)

### Dependencies

- hegemony-step-sdk 1.2.0
- hegemony-steps-container 0.60.0
