# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""commitlint skips Dependabot's own commits, and only those.

Dependabot's message cannot be wrapped, so ``commitlint.config.mjs`` skips it;
the test drives the config's ``ignores`` with node, as commitlint does. A
message that only quotes Dependabot's sign-off, or only borrows its subject,
is still linted.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

DEPENDABOT = """build(deps): bump certifi from 2026.6.17 to 2026.10.19

Bumps [certifi](https://github.com/certifi/python-certifi) from 2026.6.17 to 2026.10.19.
- [Commits](https://github.com/certifi/python-certifi/compare/2026.06.17...2026.10.19)

---
updated-dependencies:
- dependency-name: certifi
  dependency-version: 2026.10.19
  dependency-type: indirect
...

Signed-off-by: dependabot[bot] <support@github.com>
"""

PERSON = "Signed-off-by: Jane Doe <jane@example.com>"


def _ignored(messages: list[str]) -> list[bool]:
    config = (REPO_ROOT / "commitlint.config.mjs").as_uri()
    script = f"""
const {{ default: config }} = await import({json.dumps(config)});
const messages = {json.dumps(messages)};
process.stdout.write(JSON.stringify(
  messages.map((message) => config.ignores.some((ignore) => ignore(message))),
));
"""
    result = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return json.loads(result.stdout)


pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="needs node to load the config"
)


def test_a_dependabot_commit_is_skipped() -> None:
    unprefixed = DEPENDABOT.replace("build(deps): bump", "Bump", 1)
    assert _ignored([DEPENDABOT, unprefixed, DEPENDABOT.replace("\n", "\r\n")]) == [
        True,
        True,
        True,
    ]


def test_a_commit_that_only_looks_like_dependabot_is_linted() -> None:
    quoted = f"fix: pin certifi\n\nAs Dependabot wrote:\n\n{DEPENDABOT}\n{PERSON}\n"
    countersigned = f"{DEPENDABOT.rstrip()}\n{PERSON}\n"
    other_subject = DEPENDABOT.replace("build(deps): bump certifi", "feat: certifi", 1)
    no_metadata = DEPENDABOT.replace("updated-dependencies:", "dependencies:", 1)
    no_dependency = DEPENDABOT.replace("\n- dependency-name:", "\n- name:", 1)
    # Git reads trailer names in any case, so a lowercase sign-off is a second one.
    body, last = DEPENDABOT.rstrip().rsplit("\n", 1)
    lowercase_person = f"{body}\n{PERSON.lower()}\n{last}\n"
    messages = [quoted, countersigned, other_subject, no_metadata, no_dependency, lowercase_person]
    assert _ignored(messages) == [False] * 6
