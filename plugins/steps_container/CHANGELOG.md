# Changelog

## 0.73.0 (2026-12-19)

### Features

- group step settings and say what an empty box means (13cae1ef)


## 0.72.0 (2026-12-17)

### Bug fixes

- keep proxy settings for a loopback registry's token service (346a9a90)
- try HTTPS first on a loopback registry, then plain HTTP (f81b0205)
- read image IDs from a loopback registry over plain HTTP (b545265e)


## 0.69.1 (2026-12-16)

### Bug fixes

- refuse cmd.exe lines with template values on Windows (9fe8838c)

### Dependencies

- hegemony-step-sdk 1.6.0


## 0.68.0 (2026-12-14)

### Features

- keep the JSON plan for checks before apply (2608f4e6)

### Bug fixes

- skip staging only when the read-only mount exists (cfb9717f)
- read a rendered read-only setting as a boolean (b98e57cb)


## 0.67.0 (2026-12-14)

### Features

- templated state names, private Git modules and org CAs (be1439c9)


## 0.66.2 (2026-12-13)

### Bug fixes

- revoke source links even when cleanup is cancelled (d113c2d6)


## 0.66.0 (2026-12-13)

### Features

- take file-repository sources, by copy or by link (2a5cdf20)
- read file-repository run sources, copied or linked (81b94de3)

### Dependencies

- hegemony-step-sdk 1.5.0


## 0.65.0 (2026-12-13)

### Features

- add NAPALM sessions, the napalm transport and napalm steps (64d81261)

### Dependencies

- hegemony-step-sdk 1.4.0


## 0.64.0 (2026-12-13)

### Features

- ask the flow editor for a Git sources picker (43da35d1)


## 0.63.0 (2026-12-13)

### Features

- mount Git sources in container, Ansible and tf steps (4ed8e70e)
- read Git run sources the platform pins (664cb67f)

### Bug fixes

- keep sources off the attached Docker socket (1ee73058)
- keep sources off mounted folders and Dockerfile links in (91c636c4)
- name the Git source in a build's log and evidence (3a79d39f)
- copy only each source's tree and match pinned paths (d0898a0e)
- keep Git sources off the step's own paths and links (82070665)

### Dependencies

- hegemony-step-sdk 1.3.0


## 0.61.0 (2026-12-11)

### Features

- color Ansible's live output, store it as plain text (cf5678c9)

### Bug fixes

- strip string controls and private CSI sequences whole (d38ac0a0)


## 0.60.0 (2026-12-11)

### Features

- let the approval watch report checks through run access (2ba08f54)

### Dependencies

- hegemony-step-sdk 1.2.0
