// SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
// SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Conventional Commits — commitlint configuration
// Docs: https://commitlint.js.org/reference/configuration.html
//
// JavaScript rather than YAML because `ignores` only accepts predicate
// functions, which YAML cannot express. .mjs specifically:
// wagoid/commitlint-github-action rejects a .js configFile.

// The official SemVer 2.0.0 grammar from semver.org, with its capture groups
// made non-capturing, so a malformed version (01.2.3, 3.0.0.4) is linted
// rather than exempted.
const SEMVER =
  /(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*)?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?/
    .source;

// The @semantic-release/git message template from .releaserc.json, exactly.
const RELEASE_COMMIT = new RegExp(`^chore\\(release\\): ${SEMVER} \\[skip ci\\]$`);

// Dependabot writes its own commit message and cannot be told to wrap it. Its
// body links the package and quotes release notes, so a line often runs past
// body-max-line-length and the pull request fails here for a message no one
// in this repository wrote. Its commits carry its own sign-off; skip those.
//
// Skip a commit only when the whole message has Dependabot's shape: its subject
// (`Bump ...`, or `<type>(deps): Bump ...` once it copies the repository's
// Conventional Commits style), its `updated-dependencies:` block, and its
// sign-off as the last line and the only one. Text quoted from a Dependabot
// commit into a person's commit does not end that commit alone: the DCO puts
// the person's own sign-off after it, so their commit is still linted.
const DEPENDABOT_SUBJECT = /^(?:[a-z]+\(deps(?:-dev)?\): )?[Bb]ump \S/;
const DEPENDABOT_SIGNOFF = "Signed-off-by: dependabot[bot] <support@github.com>";
// Git reads a trailer's name in any case, so count `signed-off-by:` too.
const SIGNOFF_TRAILER = /^signed-off-by\s*:/i;
const DEPENDENCY_ENTRY = /^- dependency-name: \S/;

function isDependabotCommit(message) {
  const lines = message.trimEnd().split(/\r?\n/);
  const signOffs = lines.filter((line) => SIGNOFF_TRAILER.test(line));
  // The block lists at least one dependency; a bare heading is not Dependabot's.
  const metadata = lines.indexOf("updated-dependencies:");
  return (
    DEPENDABOT_SUBJECT.test(lines[0]) &&
    metadata !== -1 &&
    DEPENDENCY_ENTRY.test(lines[metadata + 1] ?? "") &&
    signOffs.length === 1 &&
    lines.at(-1) === DEPENDABOT_SIGNOFF
  );
}

// Scopes are free-form, so nobody has to look up a list: one or more
// comma-separated names (sdk, core-transports, sdk,docs), each lower-case
// letters, digits and single dashes, at most SCOPE_MAX_LENGTH characters. A
// fixed list kept rejecting new areas and sending authors to reword and
// force-push. Same rule as the hegemony host repository.
const SCOPE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SCOPE_MAX_LENGTH = 20;

function scopeFormat({ scope }) {
  if (!scope) {
    return [true];
  }
  const bad = scope
    .split(",")
    .filter((name) => !SCOPE.test(name) || name.length > SCOPE_MAX_LENGTH);
  return [
    bad.length === 0,
    `scope names must be lower-case letters, digits and single dashes, at most ` +
      `${SCOPE_MAX_LENGTH} characters, comma-separated without spaces ` +
      `(e.g. sdk, core-transports, sdk,docs); not: ${bad.map((name) => JSON.stringify(name)).join(", ")}`,
  ];
}

export default {
  extends: ["@commitlint/config-conventional"],

  plugins: [{ rules: { "scope-format": scopeFormat } }],

  // semantic-release commits the generated CHANGELOG entry as the body of its
  // release commit, whose lines run far past body-max-line-length (every
  // entry carries a full commit URL). commitlint's built-in defaultIgnores
  // skip a bare `chore(release): 1.2.3`, but the ` [skip ci]` suffix from the
  // template defeats that pattern, so the release commit would be linted and
  // fail wherever it enters a PR range. Match the template exactly, marker
  // included: `chore(release): prepare for launch` stays fully linted.
  ignores: [
    (message) => RELEASE_COMMIT.test(message.split("\n")[0]),
    (message) => isDependabotCommit(message),
  ],

  rules: {
    // Any scope, in one shape: see SCOPE above.
    "scope-format": [2, "always"],
  },
};
