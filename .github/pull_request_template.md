<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

## Summary

<!-- What changes and why. Link the issue. -->

## Checklist

- [ ] Tests added or updated; test credentials and endpoints are synthetic
- [ ] Documentation updated: one page per new handler id, `title=` and `description=` on every config field, and the plugin README names every handler id
- [ ] Commit messages follow Conventional Commits, and a breaking change is marked (`!` or a `BREAKING CHANGE:` footer); commits drive releases (a `feat`, `fix` or `perf` commit, or a `git revert` with its `This reverts commit <sha>.` line, touching a package publishes a new version of it)
- [ ] No secret, token or resolved credential reaches a log line or an error message
- [ ] New files carry an SPDX header (`reuse lint` is clean)
- [ ] Every commit is signed off (`git commit -s`)

## Verification

<!-- Commands run and their results, for example `task ci`. -->
