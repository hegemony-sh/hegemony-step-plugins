# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run the NetBox steps' integration tests against a real NetBox.

Copied from hegemony-inventory-plugins (``scripts/run_netbox_integration.py``) and
adapted: it runs ``tests/integration/external/test_ext_netbox_integration.py`` with
the ``HEGEMONY_IT_NETBOX_*`` variables, and ``--docker-services`` starts PostgreSQL
and Redis for the run. Keep the two copies alike when either changes.

NetBox runs from a source checkout, as the ``netbox-hegemony`` repository's CI runs
it: PostgreSQL and Redis come from the environment (CI service containers, or the
ones on a laptop), and NetBox's own Python packages live in an interpreter of their
own, given as ``--netbox-python``, because NetBox pins versions the workspace does
not share.

The script empties the database, applies NetBox's migrations, creates a superuser
and an API token (a v2 ``nbt_`` token where the release has them, a v1 token on
older ones), starts NetBox's development server on a free loopback port, waits until
the API answers, runs the NetBox steps' tests against it and stops the server,
whatever the outcome. CI and ``task test:integration:netbox`` both call it, so a run
on a laptop is the run CI does.

    uv run python scripts/run_netbox_integration.py \\
        --netbox ~/src/netbox --netbox-python ~/src/netbox-venv/bin/python \\
        --docker-services

Database and Redis settings come from ``DB_HOST``, ``DB_PORT``, ``DB_NAME``,
``DB_USER``, ``DB_PASSWORD``, ``REDIS_HOST`` and ``REDIS_PORT`` (defaults: a local
``netbox`` database owned by ``netbox`` with password ``netbox``, Redis on 6379).
**The database is emptied**: point it at one made for the tests, and name it with
``--empty-database``. The run refuses to start unless that name is the database it
would empty, so a laptop's own NetBox on the default names is never flushed by
accident. ``--docker-services`` instead starts a throwaway PostgreSQL and Redis in
Docker on loopback for the run, and removes them afterwards.

Extra arguments after ``--`` go to pytest::

    uv run python scripts/run_netbox_integration.py --netbox ... -- -k delta
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_MODULE = "configuration_hegemony_steps_integration"
TEST_PATH = "tests/integration/external/test_ext_netbox_integration.py"
#: What --docker-services starts; pinned as the CI service containers are.
POSTGRES_IMAGE = "postgres:16"
REDIS_IMAGE = "redis:7"
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# Read by NetBox at import. Every value is test-only: the database is throwaway and the
# server listens on loopback for the length of one run.
CONFIGURATION = '''\
"""NetBox configuration for the Hegemony step integration tests. Test use only."""

import os

ALLOWED_HOSTS = ["*"]
DATABASES = {
    "default": {
        "NAME": os.environ.get("DB_NAME", "netbox"),
        "USER": os.environ.get("DB_USER", "netbox"),
        "PASSWORD": os.environ.get("DB_PASSWORD", "netbox"),
        "HOST": os.environ.get("DB_HOST", "localhost"),
        "PORT": os.environ.get("DB_PORT", ""),
        "CONN_MAX_AGE": 300,
    }
}
_REDIS = {
    "HOST": os.environ.get("REDIS_HOST", "localhost"),
    "PORT": int(os.environ.get("REDIS_PORT", "6379")),
    "USERNAME": "",
    "PASSWORD": "",
    "SSL": False,
}
REDIS = {"tasks": {**_REDIS, "DATABASE": 0}, "caching": {**_REDIS, "DATABASE": 1}}
SECRET_KEY = os.environ["NETBOX_SECRET_KEY"]
API_TOKEN_PEPPERS = {1: os.environ["NETBOX_TOKEN_PEPPER"]}
MAX_PAGE_SIZE = 1000
LOGGING = {"version": 1, "disable_existing_loggers": True}
'''

# Run inside NetBox (``manage.py shell``): make the API user and print its token as the
# client sends it. v2 tokens (NetBox 4.5 and later) are sent as ``nbt_<key>.<secret>``;
# older releases only have v1 tokens, sent as the bare 40-character value.
MAKE_TOKEN = """
import json
from django.contrib.auth import get_user_model
from users.models import Token

user = get_user_model().objects.create_superuser("hegemony-it", "it@example.com", "unused-password")
fields = {field.name for field in Token._meta.get_fields()}
if "version" in fields:
    plaintext = Token.generate()
    token = Token(user=user, version=2, token=plaintext, write_enabled=True)
    token.save()
    value = f"nbt_{token.key}.{plaintext}"
else:
    token = Token(user=user, write_enabled=True)
    token.save()
    value = token.key
print("HEGEMONY_TOKEN=" + json.dumps(value))
"""


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _manage(python: str, netbox: Path, env: dict[str, str], *args: str, **kwargs) -> str:
    result = subprocess.run(
        [python, str(netbox / "netbox" / "manage.py"), *args],
        env=env,
        capture_output=True,
        text=True,
        **kwargs,
    )
    if result.returncode != 0:
        # The output says why (a schema from a newer NetBox, a missing setting);
        # without it the traceback names only the command.
        sys.stderr.write(result.stdout[-4000:] + result.stderr[-4000:])
        result.check_returncode()
    return result.stdout


def _wait_until_ready(url: str, token: str, server: subprocess.Popen, timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    request = urllib.request.Request(
        f"{url}/api/status/", headers={"Authorization": f"{scheme} {token}"}
    )
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError(f"NetBox exited with status {server.returncode} before answering")
        try:
            # Loopback: never through a proxy the environment may set.
            with _OPENER.open(request, timeout=5) as response:
                return json.load(response)
        except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
            last_error = exc
            time.sleep(1)
    raise RuntimeError(f"NetBox did not answer within {timeout:.0f}s: {last_error}")


def main(argv: list[str]) -> int:
    pytest_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, pytest_args = argv[:split], argv[split + 1 :]
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--netbox", required=True, type=Path, help="NetBox source checkout")
    parser.add_argument(
        "--netbox-python", required=True, help="Python interpreter with NetBox's requirements"
    )
    parser.add_argument("--timeout", type=float, default=120.0, help="seconds to wait for NetBox")
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument(
        "--empty-database",
        metavar="NAME",
        help="the database the run may empty; must match DB_NAME (default netbox)",
    )
    where.add_argument(
        "--docker-services",
        action="store_true",
        help="start a throwaway PostgreSQL and Redis in Docker for the run",
    )
    args = parser.parse_args(argv)
    if args.docker_services:
        with _docker_services() as service_env:
            os.environ.update(service_env)
            return _run(parser, args, pytest_args)
    database = os.environ.get("DB_NAME", "netbox")
    if args.empty_database != database:
        parser.error(
            f"--empty-database {args.empty_database!r} does not match the database this run "
            f"would empty ({database!r}, from DB_NAME); the run flushes it"
        )
    return _run(parser, args, pytest_args)


@contextmanager
def _docker_services() -> Iterator[dict[str, str]]:
    """PostgreSQL and Redis on loopback ports Docker picks, removed when the run ends."""
    suffix = secrets.token_hex(4)
    db, redis = f"it-steps-ext-nbdb-{suffix}", f"it-steps-ext-nbredis-{suffix}"
    try:
        for name, image, extra in (
            (db, POSTGRES_IMAGE, ["-e", "POSTGRES_USER=netbox", "-e", "POSTGRES_PASSWORD=netbox",
                                  "-e", "POSTGRES_DB=netbox", "--publish", "127.0.0.1::5432"]),
            (redis, REDIS_IMAGE, ["--publish", "127.0.0.1::6379"]),
        ):  # fmt: skip
            print(f"Starting {image} as {name}", flush=True)
            subprocess.run(
                ["docker", "run", "--detach", "--name", name, *extra, image],
                check=True,
                capture_output=True,
            )
        deadline = time.monotonic() + 60
        # -h: over TCP, so the image's init-time server (socket only) does not count.
        while subprocess.run(
            ["docker", "exec", db, "pg_isready", "-h", "127.0.0.1", "-U", "netbox"],
            check=False,
            capture_output=True,
        ).returncode:
            if time.monotonic() > deadline:
                raise RuntimeError("PostgreSQL did not become ready in 60s")
            time.sleep(0.5)
        yield {
            "DB_HOST": "127.0.0.1",
            "DB_PORT": _published(db, 5432),
            "DB_NAME": "netbox",
            "DB_USER": "netbox",
            "DB_PASSWORD": "netbox",
            "REDIS_HOST": "127.0.0.1",
            "REDIS_PORT": _published(redis, 6379),
        }
    finally:
        for name in (db, redis):
            subprocess.run(
                ["docker", "rm", "--force", "--volumes", name], check=False, capture_output=True
            )


def _published(container: str, port: int) -> str:
    out = subprocess.run(
        ["docker", "port", container, f"{port}/tcp"], check=True, capture_output=True, text=True
    ).stdout
    return next(line for line in out.splitlines() if line.startswith("127.0.0.1:")).split(":")[1]


def _run(parser: argparse.ArgumentParser, args: argparse.Namespace, pytest_args: list[str]) -> int:
    netbox: Path = args.netbox.resolve()
    if not (netbox / "netbox" / "manage.py").is_file():
        parser.error(f"{netbox} is not a NetBox checkout (no netbox/manage.py)")
    config_path = netbox / "netbox" / "netbox" / f"{CONFIG_MODULE}.py"
    config_path.write_text(CONFIGURATION, encoding="utf-8")

    env = {
        **os.environ,
        "NETBOX_CONFIGURATION": f"netbox.{CONFIG_MODULE}",
        "NETBOX_SECRET_KEY": secrets.token_urlsafe(50),
        "NETBOX_TOKEN_PEPPER": secrets.token_urlsafe(50),
        "PYTHONUNBUFFERED": "1",
    }
    python = args.netbox_python

    print("NetBox: applying migrations", flush=True)
    _manage(python, netbox, env, "migrate", "--no-input")
    _manage(python, netbox, env, "flush", "--no-input")
    output = _manage(python, netbox, env, "shell", "--no-imports", "-c", MAKE_TOKEN)
    token_lines = [line for line in output.splitlines() if line.startswith("HEGEMONY_TOKEN=")]
    if not token_lines:
        raise RuntimeError("NetBox did not print an API token")
    token = json.loads(token_lines[-1].removeprefix("HEGEMONY_TOKEN="))

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen(
            [
                python,
                str(netbox / "netbox" / "manage.py"),
                "runserver",
                "--noreload",
                f"127.0.0.1:{port}",
            ],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            status = _wait_until_ready(url, token, server, args.timeout)
            print(f"NetBox {status.get('netbox-version')} answering at {url}", flush=True)
            test_env = {
                **os.environ,
                "HEGEMONY_IT_NETBOX_URL": url,
                "HEGEMONY_IT_NETBOX_TOKEN": token,
                "HEGEMONY_IT_NETBOX_VERSION": str(status.get("netbox-version", "")),
            }
            return subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    TEST_PATH,
                    "-m",
                    "integration",
                    "-v",
                    "--tb=short",
                    *pytest_args,
                ],
                cwd=ROOT,
                env=test_env,
            ).returncode
        except BaseException:
            log.seek(0)
            sys.stderr.write(log.read().decode(errors="replace")[-20000:])
            raise
        finally:
            server.terminate()
            try:
                server.wait(timeout=15)
            except subprocess.TimeoutExpired:
                server.kill()
            config_path.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
