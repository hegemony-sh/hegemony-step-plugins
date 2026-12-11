# Changelog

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
