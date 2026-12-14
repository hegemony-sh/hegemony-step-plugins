# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Access to private Git module sources for ``tf.plan``'s ``init``.

A configuration whose modules come from a private Git repository
(``git::ssh://…`` or ``git::https://…``) needs a login when ``init`` fetches
them. The step stages the secrets under ``/hegemony/tf/git``, never in the
shared workspace, and the run script copies them to a private folder in
``/tmp`` before ``init``: OpenSSH refuses a key others can read, and staged
files are 0644. Right after ``init`` it deletes both and unsets the
variables, so providers run by ``validate`` and ``plan`` cannot read them. Git reads them from there through ``GIT_SSH_COMMAND`` and a
``store`` credential helper set by ``GIT_CONFIG_*`` variables, so nothing
lands in a module's ``.git/config`` or in the plan.

Only the plan fetches modules: the apply runs the saved plan in the plan's
working directory, where they already are.
"""

from __future__ import annotations

import re
import shlex
from typing import Any
from urllib.parse import quote

from hegemony_step_sdk import HandlerContext
from hegemony_step_sdk.ssh import validate_ssh_public_key
from hegemony_steps_container.runner import (
    StagedFile,
    is_bare_secret_ref,
    resolve_secret_values,
)

from .common import TF_ROOT

GIT_STAGE_DIR = f"{TF_ROOT}/git"
STAGED_SSH_KEY = f"{GIT_STAGE_DIR}/ssh_key"
STAGED_KNOWN_HOSTS = f"{GIT_STAGE_DIR}/known_hosts"
STAGED_CREDENTIALS = f"{GIT_STAGE_DIR}/credentials"
PRIVATE_GIT_DIR = "/tmp/hegemony-tf-git"
SSH_KEY_FILE = f"{PRIVATE_GIT_DIR}/ssh_key"
KNOWN_HOSTS_FILE = f"{PRIVATE_GIT_DIR}/known_hosts"
CREDENTIALS_FILE = f"{PRIVATE_GIT_DIR}/credentials"

#: The user name sent with a token when the entry names none. GitHub wants it
#: for installation tokens and takes any for a personal token, as GitLab does.
DEFAULT_TOKEN_USER = "x-access-token"

_TEMPLATE_RE = re.compile(r"\{\{|\{%")
#: ``host``, ``host:port`` or ``user@host[:port]`` naming one HTTPS Git server.
_CREDENTIAL_KEY_RE = re.compile(
    r"^(?:(?P<user>[A-Za-z0-9._~+-]{1,64})@)?"
    r"(?P<host>[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*)"
    r"(?::(?P<port>[0-9]{1,5}))?$"
)


def _is_secret_reference(value: str) -> bool:
    text = value.strip()
    return is_bare_secret_ref(text) or bool(_TEMPLATE_RE.search(text))


def git_access_errors(config: dict[str, Any]) -> list[str]:
    """Problems with the plan's Git access fields (empty when there are none)."""
    errors: list[str] = []
    key = config.get("git_ssh_key")
    if key not in (None, "") and (not isinstance(key, str) or not _is_secret_reference(key)):
        errors.append(
            "'git_ssh_key' must be a secret reference, such as "
            "vault://orgs/acme/secrets/git/deploy-key, not the key itself"
        )
    if any(str(line).strip() for line in config.get("git_known_hosts") or []) and not (
        isinstance(key, str) and key.strip()
    ):
        errors.append(
            "'git_known_hosts' needs 'git_ssh_key': the lines pin SSH servers only, and "
            "HTTPS modules are checked against the trusted CAs"
        )
    for index, line in enumerate(config.get("git_known_hosts") or []):
        error = known_hosts_line_error(line)
        if error:
            errors.append(f"'git_known_hosts[{index}]': {error}")
    credentials = config.get("git_credentials") or {}
    if not isinstance(credentials, dict):
        return [*errors, "'git_credentials' must map HOST to a secret reference"]
    for name, value in credentials.items():
        match = _CREDENTIAL_KEY_RE.match(str(name))
        if not match or (match["port"] and not 1 <= int(match["port"]) <= 65535):
            errors.append(
                f"'git_credentials' entry {str(name)[:100]!r} must be a host name, "
                "optionally with user@ before it and :port after it"
            )
        elif not isinstance(value, str) or not _is_secret_reference(value):
            errors.append(
                f"'git_credentials.{name}' must be a secret reference, not the token itself"
            )
    return errors


def known_hosts_line_error(line: object) -> str | None:
    """Why ``line`` is not one known_hosts entry, or None."""
    if not isinstance(line, str) or not line.strip():
        return "must be a known_hosts line: host key-type key"
    if any(ord(char) < 32 and char != "\t" for char in line):
        return "must be one line"
    fields = line.split()
    if fields[0].startswith("@"):
        fields = fields[1:]
    if len(fields) < 3:
        return "must be a known_hosts line: host key-type key"
    try:
        validate_ssh_public_key(f"{fields[1]} {fields[2]}")
    except ValueError as exc:
        return f"its key is not usable: {exc}"
    return None


def credentials_line(name: str, token: str) -> str:
    """One ``git credential-store`` line: ``https://user:token@host[:port]``."""
    match = _CREDENTIAL_KEY_RE.match(name)
    if match is None:  # validated before; a guard, not a path
        raise ValueError(f"'git_credentials' entry {name[:100]!r} is not a host")
    user = match["user"] or DEFAULT_TOKEN_USER
    host = match["host"] + (f":{match['port']}" if match["port"] else "")
    return f"https://{quote(user, safe='')}:{quote(token, safe='')}@{host}"


async def git_access_files(
    ctx: HandlerContext,
    ssh_key: str,
    known_hosts: list[str],
    credentials: dict[str, str],
) -> list[StagedFile]:
    """The staged Git secrets, resolved; empty when the step sets none."""
    files: list[StagedFile] = []
    if ssh_key.strip():
        resolved = await resolve_secret_values(ctx, {"key": ssh_key}, source="tf.git_ssh_key")
        key = resolved["key"]
        if "PRIVATE KEY" not in key:
            raise ValueError("'git_ssh_key' did not resolve to an SSH private key")
        files.append(StagedFile(STAGED_SSH_KEY, key if key.endswith("\n") else key + "\n"))
    lines = [line.strip() for line in known_hosts if line.strip()]
    if lines:
        files.append(StagedFile(STAGED_KNOWN_HOSTS, "\n".join(lines) + "\n"))
    if credentials:
        # Keyed by position: a host entry is no valid secret name.
        names = sorted(credentials)
        tokens = await resolve_secret_values(
            ctx,
            {f"entry_{index}": credentials[name] for index, name in enumerate(names)},
            source="tf.git_credentials",
        )
        entries = [
            credentials_line(name, tokens[f"entry_{index}"].strip())
            for index, name in enumerate(names)
        ]
        files.append(StagedFile(STAGED_CREDENTIALS, "\n".join(entries) + "\n"))
    return files


def git_access_lines(*, ssh_key: bool, known_hosts: bool, credentials: bool) -> list[str]:
    """Run script lines, before ``init``, that hand git its logins.

    With known hosts given, SSH checks the server's key against them alone;
    without, it trusts the key it first sees in this run (accept-new).
    """
    if not (ssh_key or credentials):
        return []
    lines = [f"mkdir -p {PRIVATE_GIT_DIR}", f"chmod 700 {PRIVATE_GIT_DIR}"]
    if ssh_key:
        ssh = ["ssh", "-i", SSH_KEY_FILE, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
        if known_hosts:
            ssh += ["-o", "StrictHostKeyChecking=yes"]
            lines += [f"cp {STAGED_KNOWN_HOSTS} {KNOWN_HOSTS_FILE}"]
        else:
            ssh += ["-o", "StrictHostKeyChecking=accept-new"]
        ssh += ["-o", f"UserKnownHostsFile={KNOWN_HOSTS_FILE}"]
        lines += [
            f"cp {STAGED_SSH_KEY} {SSH_KEY_FILE}",
            f"chmod 600 {SSH_KEY_FILE}",
            f"export GIT_SSH_COMMAND={shlex.quote(shlex.join(ssh))}",
        ]
    if credentials:
        lines += [
            f"cp {STAGED_CREDENTIALS} {CREDENTIALS_FILE}",
            f"chmod 600 {CREDENTIALS_FILE}",
            "export GIT_CONFIG_COUNT=1",
            "export GIT_CONFIG_KEY_0=credential.helper",
            f"export GIT_CONFIG_VALUE_0={shlex.quote(f'store --file={CREDENTIALS_FILE}')}",
        ]
    lines.append("export GIT_TERMINAL_PROMPT=0")
    return lines


def git_access_cleanup_lines() -> list[str]:
    """Run script lines, right after ``init``, that take the logins away again."""
    return [
        f"rm -rf {PRIVATE_GIT_DIR} {GIT_STAGE_DIR}",
        "unset GIT_SSH_COMMAND GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0",
    ]
