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


## 0.70.0 (2026-12-16)

### Features

- add GLPI change steps and approval provider (07dc43d5)

### Bug fixes

- refuse a paged list whose row count changes while it is read (aa78c8a8)
- check an update's answer before scrubbing its change-id key (5a078de1)
- read every approval request page and keep ids and passwords intact (0d643af9)
- drop the session when the entity cannot be made active (44a385dc)
