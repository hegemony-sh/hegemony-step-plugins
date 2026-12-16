# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run the integration tests of a step that calls an outside system, against a real one.

Starts the service in Docker on loopback (a port Docker picks), waits until it
answers, runs the step's tests in ``tests/integration/external/`` against it, and
removes every container and network it made, whatever the outcome. CI and
``task test:integration:<name>`` both call this script, so a run on a laptop is the
run CI does. Adapted from ``scripts/run_integration.py`` of hegemony-secret-plugins.

    uv run python scripts/run_integration_external.py http
    uv run python scripts/run_integration_external.py git --image gitea/gitea:1.25
    uv run python scripts/run_integration_external.py openbao --image openbao/openbao:2.7
    uv run python scripts/run_integration_external.py vault --image hashicorp/vault:1.21
    uv run python scripts/run_integration_external.py glpi --image ghcr.io/glpi-project/glpi:11.0.14

- ``http``: two go-httpbin servers for ``http.request``, one on plain HTTP and one
  on HTTPS with a certificate a CA made for the run signed.
- ``git``: a Gitea server on HTTPS (the run's CA again) on a Docker network made for
  the run. ``git.commit`` runs git in its runner image through the real container
  runner, on this machine's Docker daemon, attached to that network, where the
  server is ``gitea.it.test``. ``--runner-image`` picks the git image (default: the
  step's own default image); the runner always pulls, so it must be in a registry.
- ``openbao`` / ``vault``: a dev server holding the organization's secrets for
  ``secret.write``. The step reaches secrets only through the platform's secret
  store services; the tests stand in for the platform with a thin client of the
  server's KV v2 engine, storing as the platform does, and read back from the
  server.
- ``glpi``: GLPI from its official image, with MariaDB beside it on a network made
  for the run. Once GLPI has installed itself, the script turns on its REST API,
  gives the ``glpi`` user an API token and adds an API client with an app token,
  the way hegemony-inventory-plugins' GLPI runner does: GLPI stores both encrypted
  with its own key, so they are encrypted inside the container with GLPI's
  ``GLPIKey`` and written with MariaDB's client.

NetBox runs from a source checkout instead (``scripts/run_netbox_integration.py``).
Jira Cloud and ServiceNow cannot run in a container; their tests run against a
test account (see CONTRIBUTING.md).

Extra arguments after ``--`` go to pytest::

    uv run python scripts/run_integration_external.py http -- -k redirect
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from base64 import b64encode
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests" / "integration" / "external"

#: The dev servers' root token. Plainly fake on purpose: the server lives only for
#: the test run and listens on loopback.
DEV_ROOT_TOKEN = "dev-root"
#: The Gitea server's name on the run's network, and the port it serves HTTPS on.
GITEA_HOST = "gitea.it.test"
GITEA_PORT = 3000
GITEA_USER = "hegemony-it"
#: MariaDB beside GLPI; test use only, on a network that lives for one run.
GLPI_DB_IMAGE = "mariadb:11.4"
GLPI_DB_PASSWORD = "glpi-integration"
#: The id of GLPI's own ``glpi`` super-admin, who signs in, is asked and approves.
GLPI_USER_ID = "2"
#: Run inside the GLPI container: print each line of stdin encrypted with GLPI's key,
#: as GLPI stores API tokens. Stdin, not arguments: a process listing shows arguments.
#: GLPI 11 and 12 load GLPIKey through Composer; GLPI 10 through its own autoloader.
GLPI_ENCRYPT_PHP = """<?php
chdir('/var/www/glpi');
require 'vendor/autoload.php';
if (!class_exists('GLPIKey')) {
    define('GLPI_ROOT', '/var/www/glpi');
    require_once 'inc/based_config.php';
    require_once 'inc/autoload.function.php';
}
if (!defined('GLPI_CONFIG_DIR')) {
    define('GLPI_CONFIG_DIR', getenv('GLPI_CONFIG_DIR') ?: '/var/glpi/config');
}
$key = new GLPIKey();
foreach (file('php://stdin', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $value) {
    echo $key->encrypt($value), "\\n";
}
"""
#: Container and network names start with this, so a run never touches others'.
PREFIX = "it-steps-ext"


@dataclass(frozen=True)
class Service:
    """One outside system: its default image and the test module that drives it."""

    default_image: str
    test_path: str
    start: Callable[[Stack, str, argparse.Namespace], dict[str, str]]


class Stack:
    """The containers and networks of one run, removed when it ends."""

    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir
        self.run_id = uuid.uuid4().hex[:8]
        self.containers: list[str] = []
        self.networks: list[str] = []

    def name(self, role: str) -> str:
        return f"{PREFIX}-{role}-{self.run_id}"

    def network(self) -> str:
        name = self.name("net")
        _docker("network", "create", name, capture=True)
        self.networks.append(name)
        return name

    def run(self, role: str, image: str, *args: str, port: int, command: tuple[str, ...] = ()):
        """Start ``image`` detached, published on a loopback port; return (name, host port)."""
        name = self.name(role)
        print(f"Starting {image} as {name}", flush=True)
        # No --rm: a server that exits at startup keeps its log for the failure path.
        self.containers.append(name)
        _docker(
            "run",
            "--detach",
            "--name",
            name,
            # Loopback only, on a port Docker picks: nothing outside this host reaches
            # the server, and parallel runs do not collide.
            "--publish",
            f"127.0.0.1::{port}",
            *args,
            image,
            *command,
            capture=True,
        )
        return name, _host_port(name, port)

    def close(self) -> None:
        for name in reversed(self.containers):
            subprocess.run(
                ["docker", "rm", "--force", "--volumes", name], check=False, capture_output=True
            )
        for name in self.networks:
            subprocess.run(["docker", "network", "rm", name], check=False, capture_output=True)

    def logs(self) -> None:
        for name in self.containers:
            print(f"--- docker logs {name}", file=sys.stderr, flush=True)
            subprocess.run(["docker", "logs", "--tail", "60", name], check=False)


def _docker(*args: str, capture: bool = False) -> str:
    result = subprocess.run(
        ["docker", *args], check=True, text=True, stdout=subprocess.PIPE if capture else None
    )
    return (result.stdout or "").strip()


def _host_port(container: str, container_port: int) -> int:
    ports = json.loads(
        _docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", container, capture=True)
    )
    for binding in ports.get(f"{container_port}/tcp") or []:
        if binding.get("HostIp") in ("127.0.0.1", "0.0.0.0", ""):
            return int(binding["HostPort"])
    raise RuntimeError(f"container {container} publishes no port for {container_port}/tcp")


def _openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_ca(directory: Path, names: list[str]) -> tuple[Path, Path, Path]:
    """A CA made for the run and a server certificate it signed for ``names``.

    Returns (CA certificate, server certificate, server key). Both certificates are
    valid for two days. The key is world-readable: a server that does not run as
    root (Gitea) reads it from a mounted folder, and it protects nothing but this run.
    """
    ca_key, ca_cert = directory / "ca.key", directory / "ca.crt"
    key, csr, cert = directory / "tls.key", directory / "tls.csr", directory / "tls.crt"
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=Hegemony integration test CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", str(ca_key), "-out", str(ca_cert),
    )  # fmt: skip
    _openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={names[0]}",
        "-keyout", str(key), "-out", str(csr),
    )  # fmt: skip
    san = ",".join(f"IP:{n}" if n.replace(".", "").isdigit() else f"DNS:{n}" for n in names)
    extensions = directory / "tls.ext"
    extensions.write_text(
        f"subjectAltName={san}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
    )
    _openssl(
        "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-CAcreateserial", "-days", "2", "-extfile", str(extensions), "-out", str(cert),
    )  # fmt: skip
    for path in (key, cert, ca_cert):
        path.chmod(0o644)
    directory.chmod(0o755)
    return ca_cert, cert, key


def wait_http(url: str, timeout_s: float, ca_file: Path | None = None, ok=(200,)) -> None:
    deadline = time.monotonic() + timeout_s
    last_error = "no answer"
    context = ssl.create_default_context(cafile=str(ca_file)) if ca_file else None
    # Loopback: never through a proxy the environment may set.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
    )
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=2) as response:
                if response.status in ok:
                    return
                last_error = f"HTTP {response.status}"
        except urllib.error.HTTPError as e:
            if e.code in ok:
                return
            last_error = f"HTTP {e.code}"
        except (urllib.error.URLError, ConnectionError, TimeoutError, ssl.SSLError) as e:
            last_error = str(e)
        time.sleep(0.5)
    raise RuntimeError(f"{url} did not answer in {timeout_s:.0f}s: {last_error}")


# --- Services ----------------------------------------------------------------


def start_http(stack: Stack, image: str, args: argparse.Namespace) -> dict[str, str]:
    tls = stack.workdir / "tls"
    tls.mkdir()
    ca, _, _ = make_ca(tls, ["localhost", "127.0.0.1"])
    _, plain_port = stack.run("httpbin", image, port=8080)
    _, secure_port = stack.run(
        "httpbins",
        image,
        "--volume",
        f"{tls}:/tls:ro",
        # Variables rather than flags: the image's entrypoint moved between releases.
        "-e",
        "HTTPS_CERT_FILE=/tls/tls.crt",
        "-e",
        "HTTPS_KEY_FILE=/tls/tls.key",
        port=8080,
    )
    plain_url = f"http://127.0.0.1:{plain_port}"
    # "localhost", a name the run's certificate is made for, as is 127.0.0.1.
    secure_url = f"https://localhost:{secure_port}"
    wait_http(plain_url + "/status/200", args.startup_timeout)
    wait_http(secure_url + "/status/200", args.startup_timeout, ca)
    return {
        "HEGEMONY_IT_HTTP_URL": plain_url,
        "HEGEMONY_IT_HTTPS_URL": secure_url,
        "HEGEMONY_IT_HTTPS_CA": str(ca),
    }


def start_git(stack: Stack, image: str, args: argparse.Namespace) -> dict[str, str]:
    tls = stack.workdir / "tls"
    tls.mkdir()
    ca, _, _ = make_ca(tls, [GITEA_HOST, "localhost", "127.0.0.1"])
    network = stack.network()
    env = {
        "USER_UID": "1000",
        "USER_GID": "1000",
        "GITEA__database__DB_TYPE": "sqlite3",
        "GITEA__security__INSTALL_LOCK": "true",
        "GITEA__server__PROTOCOL": "https",
        "GITEA__server__HTTP_PORT": str(GITEA_PORT),
        "GITEA__server__DOMAIN": GITEA_HOST,
        "GITEA__server__ROOT_URL": f"https://{GITEA_HOST}:{GITEA_PORT}/",
        "GITEA__server__CERT_FILE": "/tls/tls.crt",
        "GITEA__server__KEY_FILE": "/tls/tls.key",
        "GITEA__server__DISABLE_SSH": "true",
        "GITEA__service__DISABLE_REGISTRATION": "true",
        "GITEA__repository__DEFAULT_BRANCH": "main",
        "GITEA__log__LEVEL": "Warn",
    }
    env_args = [arg for key, value in env.items() for arg in ("-e", f"{key}={value}")]
    name, port = stack.run(
        "gitea",
        image,
        "--network",
        network,
        "--network-alias",
        GITEA_HOST,
        "--volume",
        f"{tls}:/tls:ro",
        *env_args,
        port=GITEA_PORT,
    )
    api = f"https://127.0.0.1:{port}"
    wait_http(api + "/api/healthz", args.startup_timeout, ca)
    password = secrets.token_urlsafe(18)
    # The CLI reads the configuration the image's entrypoint wrote from the variables.
    deadline = time.monotonic() + args.startup_timeout
    while True:
        made = subprocess.run(
            ["docker", "exec", "-u", "git", name, "gitea", "admin", "user", "create",
             "--username", GITEA_USER, "--password", password, "--email", "it@example.com",
             "--admin", "--must-change-password=false"],
            check=False, capture_output=True, text=True,
        )  # fmt: skip
        if made.returncode == 0:
            break
        if time.monotonic() > deadline:
            raise RuntimeError(f"could not create the Gitea user: {made.stderr[-500:]}")
        time.sleep(1)
    token = _gitea_token(api, password, ca)
    return {
        "HEGEMONY_IT_GITEA_API": api,
        "HEGEMONY_IT_GITEA_CLONE_BASE": f"https://{GITEA_HOST}:{GITEA_PORT}",
        "HEGEMONY_IT_GITEA_NETWORK": network,
        "HEGEMONY_IT_GITEA_USER": GITEA_USER,
        "HEGEMONY_IT_GITEA_TOKEN": token,
        "HEGEMONY_IT_GITEA_CA": str(ca),
        **({"HEGEMONY_IT_GIT_RUNNER_IMAGE": args.runner_image} if args.runner_image else {}),
    }


def _gitea_token(api: str, password: str, ca: Path) -> str:
    """An access token for the test user, made with its password (never printed)."""
    request = urllib.request.Request(
        f"{api}/api/v1/users/{GITEA_USER}/tokens",
        data=json.dumps(
            {"name": f"it-{uuid.uuid4().hex[:6]}", "scopes": ["write:repository", "write:user"]}
        ).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Basic "
            + b64encode(f"{GITEA_USER}:{password}".encode()).decode("ascii"),
        },
        method="POST",
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))),
    )
    with opener.open(request, timeout=10) as response:
        return json.load(response)["sha1"]


def _start_vault(env_name: str) -> Callable[[Stack, str, argparse.Namespace], dict[str, str]]:
    def start(stack: Stack, image: str, args: argparse.Namespace) -> dict[str, str]:
        _, port = stack.run("vault", image, "-e", f"{env_name}={DEV_ROOT_TOKEN}", port=8200)
        address = f"http://127.0.0.1:{port}"
        wait_http(address + "/v1/sys/health", args.startup_timeout)
        return {"HEGEMONY_IT_VAULT_ADDR": address, "HEGEMONY_IT_VAULT_TOKEN": DEV_ROOT_TOKEN}

    return start


def _glpi_api_answers(url: str) -> bool:
    """GLPI has installed itself once its API answers JSON, even to refuse: it starts off."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{url}/apirest.php/", timeout=5) as response:
            body = response.read()
    except urllib.error.HTTPError as exc:
        body = exc.read()
    except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
        return False
    try:
        return isinstance(json.loads(body), list | dict)
    except ValueError:
        return False


def start_glpi(stack: Stack, image: str, args: argparse.Namespace) -> dict[str, str]:
    network = stack.network()
    db, _ = stack.run(
        "glpi-db",
        args.db_image or GLPI_DB_IMAGE,
        "--network", network,
        "-e", f"MARIADB_ROOT_PASSWORD={GLPI_DB_PASSWORD}",
        "-e", "MARIADB_DATABASE=glpi",
        "-e", "MARIADB_USER=glpi",
        "-e", f"MARIADB_PASSWORD={GLPI_DB_PASSWORD}",
        port=3306,
    )  # fmt: skip
    deadline = time.monotonic() + args.startup_timeout
    ping = ["docker", "exec", db, "mariadb-admin", "ping", "-uroot", f"-p{GLPI_DB_PASSWORD}"]
    while subprocess.run([*ping, "--silent"], capture_output=True).returncode != 0:
        if time.monotonic() > deadline:
            raise RuntimeError("MariaDB did not start")
        time.sleep(2)
    print(f"Starting {image}; it installs itself (a few minutes)", flush=True)
    glpi, port = stack.run(
        "glpi",
        image,
        "--network", network,
        "-e", f"GLPI_DB_HOST={db}",
        "-e", "GLPI_DB_PORT=3306",
        "-e", "GLPI_DB_NAME=glpi",
        "-e", "GLPI_DB_USER=glpi",
        "-e", f"GLPI_DB_PASSWORD={GLPI_DB_PASSWORD}",
        port=80,
    )  # fmt: skip
    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + max(args.startup_timeout, 600.0)
    while not _glpi_api_answers(url):
        if time.monotonic() > deadline:
            raise RuntimeError(f"GLPI did not install itself at {url}")
        time.sleep(4)
    user_token, app_token = secrets.token_hex(20), secrets.token_hex(20)
    script = stack.workdir / "encrypt.php"
    script.write_text(GLPI_ENCRYPT_PHP)
    # Readable by the container's own user.
    script.chmod(0o644)
    _docker("cp", str(script), f"{glpi}:/tmp/hegemony-encrypt.php")
    encrypted = subprocess.run(
        ["docker", "exec", "-i", glpi, "php", "/tmp/hegemony-encrypt.php"],
        input=f"{user_token}\n{app_token}\n",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    if len(encrypted) != 2:
        raise RuntimeError("GLPI did not encrypt the tokens")
    user_secret, app_secret = encrypted
    # The values are hex and base64: nothing in them needs quoting beyond the quotes.
    sql = f"""
UPDATE glpi_configs SET value='1' WHERE context='core' AND name='enable_api';
UPDATE glpi_configs SET value='1'
  WHERE context='core' AND name='enable_api_login_external_token';
UPDATE glpi_users SET api_token='{user_secret}' WHERE name='glpi';
INSERT INTO glpi_apiclients (entities_id, is_recursive, name, is_active, app_token, dolog_method)
  VALUES (0, 1, 'hegemony-integration', 1, '{app_secret}', 0);
"""
    subprocess.run(
        ["docker", "exec", "-i", db, "mariadb", "-uroot", f"-p{GLPI_DB_PASSWORD}", "glpi"],
        input=sql,
        text=True,
        check=True,
    )
    return {
        "HEGEMONY_IT_STEPS_GLPI_URL": url,
        "HEGEMONY_IT_STEPS_GLPI_USER_TOKEN": user_token,
        "HEGEMONY_IT_STEPS_GLPI_APP_TOKEN": app_token,
        "HEGEMONY_IT_STEPS_GLPI_USER_ID": GLPI_USER_ID,
    }


SERVICES: dict[str, Service] = {
    "http": Service(
        default_image="ghcr.io/mccutchen/go-httpbin:latest",
        test_path="tests/integration/external/test_ext_http_integration.py",
        start=start_http,
    ),
    "git": Service(
        default_image="gitea/gitea:latest",
        test_path="tests/integration/external/test_ext_git_integration.py",
        start=start_git,
    ),
    "openbao": Service(
        default_image="openbao/openbao:latest",
        test_path="tests/integration/external/test_ext_secret_integration.py",
        start=_start_vault("BAO_DEV_ROOT_TOKEN_ID"),
    ),
    "vault": Service(
        default_image="hashicorp/vault:latest",
        test_path="tests/integration/external/test_ext_secret_integration.py",
        start=_start_vault("VAULT_DEV_ROOT_TOKEN_ID"),
    ),
    "glpi": Service(
        default_image="ghcr.io/glpi-project/glpi:latest",
        test_path="tests/integration/external/test_ext_glpi_integration.py",
        start=start_glpi,
    ),
}


def _docker_endpoint() -> str:
    """The daemon the docker CLI uses: ``DOCKER_HOST``, else the current context's endpoint.

    The steps get it as their sandbox daemon, so they reach the containers and
    network this script started, whatever context or rootless socket is active.
    """
    if os.environ.get("DOCKER_HOST"):
        return os.environ["DOCKER_HOST"]
    current = subprocess.run(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        check=False,
        capture_output=True,
        text=True,
    )
    return current.stdout.strip() or "unix:///var/run/docker.sock"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("service", choices=sorted(SERVICES))
    parser.add_argument("--image", help="server image (default: the service's latest)")
    parser.add_argument(
        "--runner-image", help="git only: the git runner image git.commit runs (default: its own)"
    )
    parser.add_argument(
        "--db-image", help=f"glpi only: the MariaDB image beside GLPI (default: {GLPI_DB_IMAGE})"
    )
    parser.add_argument(
        "--startup-timeout", type=float, default=120.0, help="seconds to wait for the server"
    )
    # Split off what follows "--" by hand, as hegemony-secret-plugins' runner does.
    argv = sys.argv[1:] if argv is None else argv
    pytest_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, pytest_args = argv[:split], argv[split + 1 :]
    args = parser.parse_args(argv)

    service = SERVICES[args.service]
    image = args.image or service.default_image
    with tempfile.TemporaryDirectory(prefix="hegemony-it-ext-") as workdir:
        stack = Stack(Path(workdir))
        try:
            try:
                test_env = service.start(stack, image, args)
            except Exception:
                stack.logs()
                raise
            print(f"{image} is up", flush=True)
            result = subprocess.run(
                [sys.executable, "-m", "pytest", service.test_path, "-m", "integration",
                 "-v", "--tb=short", *pytest_args],
                cwd=ROOT,
                env={
                    **os.environ,
                    **test_env,
                    "HEGEMONY_IT_IMAGE": image,
                    "HEGEMONY_IT_DOCKER_HOST": _docker_endpoint(),
                },
                check=False,
            )  # fmt: skip
            if result.returncode != 0:
                stack.logs()
            return result.returncode
        finally:
            stack.close()


if __name__ == "__main__":
    sys.exit(main())
