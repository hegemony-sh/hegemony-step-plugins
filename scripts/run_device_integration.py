# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run the device and runner steps' integration tests against throwaway containers.

Starts the suite's lab in Docker, describes it to the tests in ``HEGEMONY_IT_*``
variables, runs the suite's tests and removes everything it started, whatever
the outcome. CI and ``task test:integration:<suite>`` both call this script, so
a run on a laptop is the run CI does.

    uv run python scripts/run_device_integration.py network
    uv run python scripts/run_device_integration.py runners
    uv run python scripts/run_device_integration.py runners --build-runner-images
    uv run python scripts/run_device_integration.py srlinux --image ghcr.io/nokia/srlinux:26.7.2

Suites:

``network``
    The netcli, napalm, shell, netconf and probe steps and the device transports
    (netmiko, scrapli, napalm, asyncssh). The napalm steps run NAPALM's IOS
    driver against vtysh, which has no candidate store, so they read and fail
    safely there but commit nothing. The lab is two containers on loopback ports:
    ``netlab``, built from ``tests/integration/network/netlab`` (FRRouting's
    vtysh behind OpenSSH, a shell user, snmpd, nginx with a certificate made for
    the run, a Dante SOCKS5 proxy, dnsmasq), and a netopeer2 NETCONF server with
    the tests' own YANG module installed. A few probe tests use the netlab
    container's own address, which a Linux host reaches directly.

``runners``
    ``container.run``, ``ansible.playbook`` and ``tf.plan``/``tf.apply`` on this
    host's Docker daemon, as the sandbox daemon. The ``netlab`` container joins
    a Docker network made for the run, which the step containers join too, so
    Ansible configures it by name. The tools run in the steps' default images
    (the published runner images), in ``--ansible-image``/``--tofu-image``, or
    with ``--build-runner-images`` in images built from ``images/`` with each
    image's default variant. The steps always pull their image, so built
    images are pushed to a registry on loopback started for the run, and the
    other two options take an image a registry serves.

``srlinux``
    netcli, NETCONF and gNMI against Nokia SR Linux, deployed with containerlab
    (``--clab-image``, the official containerlab release image) from
    ``tests/integration/containerlab/srlinux.clab.yml``. Needs a privileged
    Docker host with the kernel modules containerlab checks for (GitHub's
    ubuntu runners have them); minutes to boot. The gNMI tests trust the CA
    containerlab made for the lab, which signed the node's certificate.

The lab's passwords and SNMP keys are random for each run and the containers
listen on loopback only (the runner suite's on a Docker network of its own),
so nothing outside the host reaches them.

Extra arguments after ``--`` go to pytest::

    uv run python scripts/run_device_integration.py network -- -k netconf
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NETLAB_DIR = ROOT / "tests/integration/network/netlab"
NETCONF_YANG = ROOT / "tests/integration/network/netconf/hegemony-it.yang"
CLAB_TOPOLOGY = ROOT / "tests/integration/containerlab/srlinux.clab.yml"

#: netopeer2 with sysrepo; the image has no version tags but "latest", so it is
#: pinned by digest. Its root password ("root") is the image's own.
NETCONF_IMAGE = (
    "sysrepo/sysrepo-netopeer2@sha256:"
    "36cc1d841c97f118d62f775024d60fb1ce210c3bca6b32135c1a9e5a358a1cc9"
)
NETCONF_USER, NETCONF_PASSWORD = "root", "root"
SRLINUX_IMAGE = "ghcr.io/nokia/srlinux:26.7.2"
CLAB_IMAGE = "ghcr.io/srl-labs/clab:0.83.0"
#: The registry that serves runner images built here: the steps always pull.
REGISTRY_IMAGE = (
    "ghcr.io/distribution/distribution:3.0.0@sha256:"
    "4ba3adf47f5c866e9a29288c758c5328ef03396cb8f5f6454463655fa8bc83e2"
)
#: SR Linux's factory login, which containerlab keeps.
SRLINUX_USER, SRLINUX_PASSWORD = "admin", "NokiaSrl1!"
#: The gNMI servers containerlab configures on SR Linux: TLS with a certificate
#: its lab CA signed, and (on recent containerlab releases) one without TLS.
SRLINUX_GNMI_PORT, SRLINUX_GNMI_INSECURE_PORT = 57400, 57401

#: The netlab ports, published on loopback.
NETLAB_PORTS = {"SSH": "22/tcp", "SNMP": "161/udp", "SOCKS": "1080/tcp", "HTTP": "8080/tcp"}
NETLAB_PORTS["TLS"] = "8443/tcp"

#: Runner images built from images/ with --build-runner-images, and the variable
#: that hands each to the tests.
RUNNER_IMAGES = {"ansible-runner": "ANSIBLE_IMAGE", "opentofu-runner": "TOFU_IMAGE"}

SUITE_TESTS = {
    "network": "tests/integration/network",
    "runners": "tests/integration/runners",
    "srlinux": "tests/integration/containerlab",
}


def _docker(*args: str, capture: bool = False, input_bytes: bytes | None = None) -> str:
    result = subprocess.run(
        ["docker", *args],
        check=True,
        stdout=subprocess.PIPE if capture else None,
        input=input_bytes,
    )
    return (result.stdout or b"").decode().strip()


def _quiet(*args: str) -> None:
    subprocess.run(["docker", *args], check=False, capture_output=True)


def _content_tag(name: str, directory: Path, build_args: dict[str, str] | None = None) -> str:
    """A tag naming what ``directory`` holds, so an unchanged lab is built only once."""
    digest = hashlib.sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        digest.update(path.relative_to(directory).as_posix().encode())
        digest.update(path.read_bytes())
    for key, value in sorted((build_args or {}).items()):
        digest.update(f"{key}={value}".encode())
    return f"hegemony-it-{name}:{digest.hexdigest()[:16]}"


def _build(name: str, directory: Path, build_args: dict[str, str] | None = None) -> str:
    tag = _content_tag(name, directory, build_args)
    exists = subprocess.run(["docker", "image", "inspect", tag], check=False, capture_output=True)
    if exists.returncode == 0:
        print(f"Using {tag}, already built", flush=True)
        return tag
    print(f"Building {tag} from {directory.relative_to(ROOT)}", flush=True)
    args = [
        arg
        for key, value in (build_args or {}).items()
        for arg in ("--build-arg", f"{key}={value}")
    ]
    _docker("build", "--tag", tag, *args, str(directory))
    return tag


def _host_port(container: str, port: str) -> int:
    ports = json.loads(
        _docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", container, capture=True)
    )
    for binding in ports.get(port) or []:
        if binding.get("HostIp") in ("127.0.0.1", "0.0.0.0", ""):
            return int(binding["HostPort"])
    raise RuntimeError(f"{container} publishes no port for {port}")


def _wait_ssh_banner(host: str, port: int, timeout_s: float, container: str) -> None:
    """Wait until ``host:port`` greets with an SSH banner."""
    deadline = time.monotonic() + timeout_s
    last = "no answer"
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=3) as sock:
                sock.settimeout(3)
                banner = sock.recv(64)
                if banner.startswith(b"SSH-"):
                    return
                last = repr(banner)
        except OSError as exc:
            last = str(exc)
        time.sleep(1)
    _quiet_logs(container)
    raise RuntimeError(f"{container} served no SSH on {host}:{port} in {timeout_s:.0f}s: {last}")


def _wait_port(host: str, port: int, timeout_s: float, container: str) -> None:
    """Wait until ``host:port`` accepts a TCP connection."""
    deadline = time.monotonic() + timeout_s
    last = "no answer"
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=3):
                return
        except OSError as exc:
            last = str(exc)
        time.sleep(1)
    _quiet_logs(container)
    raise RuntimeError(f"{container} accepted nothing on {host}:{port} in {timeout_s:.0f}s: {last}")


def _wait_exec(container: str, command: str, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        done = subprocess.run(
            ["docker", "exec", container, "sh", "-c", command], check=False, capture_output=True
        )
        if done.returncode == 0:
            return
        time.sleep(1)
    _quiet_logs(container)
    raise RuntimeError(f"{container} did not become ready in {timeout_s:.0f}s ({command})")


def _quiet_logs(container: str) -> None:
    subprocess.run(["docker", "logs", "--tail", "60", container], check=False)


@contextmanager
def _container(name: str) -> Iterator[str]:
    try:
        yield name
    finally:
        _quiet("rm", "--force", "--volumes", name)


def _make_pki(directory: Path) -> tuple[Path, Path]:
    """A CA and a server certificate it signed, for netlab.test and 127.0.0.1.

    Returns the CA's certificate and the server's. The server key and
    certificate are written as server.key and server.crt, where nginx reads them.
    """

    def openssl(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=directory)

    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=Hegemony integration test CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.crt",
    )  # fmt: skip
    (directory / "server.ext").write_text(
        "subjectAltName=DNS:netlab.test,IP:127.0.0.1\n"
        "extendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n"
    )
    openssl(
        "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=netlab.test",
        "-keyout", "server.key", "-out", "server.csr",
    )  # fmt: skip
    openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "2", "-extfile", "server.ext", "-out", "server.crt",
    )  # fmt: skip
    # nginx's master process reads the key as root; the directory is the run's own.
    (directory / "server.key").chmod(0o644)
    return directory / "ca.crt", directory / "server.crt"


def _start_netlab(stack: ExitStack, image: str, run_id: str, network: str = "") -> dict[str, str]:
    """Start netlab; returns the variables that describe it to the tests."""
    tls_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="hegemony-it-tls-")))
    ca_file, cert_file = _make_pki(tls_dir)
    credentials = {
        "CLI_PASSWORD": secrets.token_urlsafe(18),
        "SHELL_PASSWORD": secrets.token_urlsafe(18),
        "SNMP_COMMUNITY": f"it-{secrets.token_hex(8)}",
        "SNMP_USER": "hegemony-it",
        "SNMP_AUTH_KEY": secrets.token_hex(12),
        "SNMP_PRIV_KEY": secrets.token_hex(12),
    }
    container = stack.enter_context(_container(f"hegemony-it-netlab-{run_id}"))
    env_args = [
        arg for key, value in credentials.items() for arg in ("-e", f"NETLAB_{key}={value}")
    ]
    publish = [arg for port in NETLAB_PORTS.values() for arg in ("--publish", f"127.0.0.1::{port}")]
    network_args = ["--network", network, "--network-alias", "netlab"] if network else []
    print(f"Starting {image} as {container}", flush=True)
    _docker(
        "run", "--detach", "--name", container, "--hostname", "netlab",
        # FRRouting's zebra and mgmtd need these to start.
        "--cap-add", "NET_ADMIN", "--cap-add", "SYS_ADMIN",
        "--volume", f"{tls_dir}:/tls:ro",
        *publish, *network_args, *env_args, image,
        capture=True,
    )  # fmt: skip
    ports = {name: _host_port(container, port) for name, port in NETLAB_PORTS.items()}
    _wait_ssh_banner("127.0.0.1", ports["SSH"], 60, container)
    _wait_exec(
        container,
        "vtysh -c 'show running-config' | grep -q '^hostname netlab' "
        "&& pgrep snmpd && pgrep nginx && pgrep sockd && pgrep dnsmasq",
        60,
    )
    variables = {f"NETLAB_{key}": value for key, value in credentials.items()}
    variables.update({f"NETLAB_{name}_PORT": str(port) for name, port in ports.items()})
    # The container's own address, for the probes that need the real port (a
    # published port's proxy accepts connections while the service is down) or
    # port 53 (the DNS resolver). Reachable from the host on Linux.
    address = _docker(
        "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        container, capture=True,
    )  # fmt: skip
    variables.update(
        NETLAB_CONTAINER=container,
        NETLAB_HOST="127.0.0.1",
        NETLAB_ADDRESS=address.split()[0] if address else "",
        NETLAB_CA=str(ca_file),
        NETLAB_CERT=str(cert_file),
    )
    return variables


def _start_netconf(stack: ExitStack, image: str, run_id: str) -> dict[str, str]:
    """Start netopeer2 with the tests' YANG module; returns the tests' variables."""
    container = stack.enter_context(_container(f"hegemony-it-netconf-{run_id}"))
    print(f"Starting {image} as {container}", flush=True)
    _docker("run", "--detach", "--name", container, "--publish", "127.0.0.1::830", image)
    port = _host_port(container, "830/tcp")
    _wait_ssh_banner("127.0.0.1", port, 60, container)
    _docker("cp", str(NETCONF_YANG), f"{container}:/tmp/{NETCONF_YANG.name}")
    _docker("exec", container, "sysrepoctl", "--install", f"/tmp/{NETCONF_YANG.name}")
    # The server reads the module set at start; supervisord starts it again.
    _docker("exec", container, "pkill", "-f", "/usr/sbin/netopeer2-server")
    time.sleep(1)
    _wait_exec(container, "pgrep -f /usr/sbin/netopeer2-server", 30)
    _wait_ssh_banner("127.0.0.1", port, 60, container)
    return {
        "NETCONF_CONTAINER": container,
        "NETCONF_HOST": "127.0.0.1",
        "NETCONF_PORT": str(port),
        "NETCONF_USERNAME": NETCONF_USER,
        "NETCONF_PASSWORD": NETCONF_PASSWORD,
    }


def _start_registry(stack: ExitStack, run_id: str) -> str:
    """Start a registry on loopback; returns its ``host:port``.

    The runner steps always pull their image, so an image built here reaches
    them only through a registry. Docker trusts a registry on 127.0.0.0/8 over
    plain HTTP, so this one needs no certificate.
    """
    container = stack.enter_context(_container(f"hegemony-it-registry-{run_id}"))
    print(f"Starting {REGISTRY_IMAGE} as {container}", flush=True)
    _docker(
        "run", "--detach", "--name", container, "--publish", "127.0.0.1::5000", REGISTRY_IMAGE
    )  # fmt: skip
    port = _host_port(container, "5000/tcp")
    deadline = time.monotonic() + 30
    while True:
        # http.client, not urllib: no proxy from the environment on loopback.
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request("GET", "/v2/")
            if connection.getresponse().status == 200:
                return f"127.0.0.1:{port}"
        except OSError:
            pass  # not listening yet: try again until the deadline
        finally:
            connection.close()
        if time.monotonic() > deadline:
            raise RuntimeError(f"{container} did not answer on 127.0.0.1:{port}")
        time.sleep(0.5)


def _publish(stack: ExitStack, registry: str, tag: str) -> str:
    """Push the local image ``tag`` to ``registry``; returns the reference to pull."""
    reference = f"{registry}/{tag}"
    _docker("tag", tag, reference)
    stack.callback(_quiet, "image", "rm", reference)
    _docker("push", reference)
    return reference


def _default_variant_args(image_dir: Path) -> dict[str, str]:
    variants = image_dir / "variants.json"
    if not variants.exists():
        return {}
    data = json.loads(variants.read_text())
    return dict(data["variants"][data["default"]])


def _network_lab(stack: ExitStack, args: argparse.Namespace, run_id: str) -> dict[str, str]:
    netlab = args.netlab_image or _build("netlab", NETLAB_DIR)
    variables = _start_netlab(stack, netlab, run_id)
    variables.update(_start_netconf(stack, args.netconf_image, run_id))
    return variables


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


def _runners_lab(stack: ExitStack, args: argparse.Namespace, run_id: str) -> dict[str, str]:
    netlab = args.netlab_image or _build("netlab", NETLAB_DIR)
    network = f"hegemony-it-runners-{run_id}"
    _docker("network", "create", network, capture=True)
    stack.callback(_quiet, "network", "rm", network)
    variables = _start_netlab(stack, netlab, run_id, network=network)
    variables.update(
        DOCKER_NETWORK=network,
        NETLAB_ALIAS="netlab",
        DOCKER_HOST=_docker_endpoint(),
    )
    chosen = {"ANSIBLE_IMAGE": args.ansible_image, "TOFU_IMAGE": args.tofu_image}
    registry = None
    for name, variable in RUNNER_IMAGES.items():
        if chosen[variable]:
            variables[variable] = chosen[variable]
        elif args.build_runner_images:
            directory = ROOT / "images" / name
            built = _build(name, directory, _default_variant_args(directory))
            registry = registry or _start_registry(stack, run_id)
            variables[variable] = _publish(stack, registry, built)
    return variables


def _clab(workdir: Path, clab_image: str, *command: str, env: dict[str, str]) -> str:
    """Run containerlab from its release image, as its documentation runs it."""
    env_args = [arg for key, value in env.items() for arg in ("-e", f"{key}={value}")]
    return _docker(
        "run", "--rm", "--privileged", "--network", "host", "--pid", "host",
        "--volume", "/var/run/docker.sock:/var/run/docker.sock",
        "--volume", "/var/run/netns:/var/run/netns",
        "--volume", "/var/lib/docker/containers:/var/lib/docker/containers",
        "--volume", f"{workdir}:{workdir}", "--workdir", str(workdir),
        *env_args, clab_image, "containerlab", *command,
        capture=True,
    )  # fmt: skip


def _container_address(container: str) -> str:
    """The IPv4 address ``container`` has on its Docker network.

    containerlab (0.83 and later) starts each node in the network namespace of
    a ``<node>-netns`` container, so the node itself reports no address; its
    network mode, ``container:<id>``, names the container that holds it.
    """
    name = container
    for _ in range(3):
        address = _docker(
            "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
            name, capture=True,
        ).split()  # fmt: skip
        if address:
            return address[0]
        mode = _docker("inspect", "--format", "{{.HostConfig.NetworkMode}}", name, capture=True)
        if not mode.startswith("container:"):
            break
        name = mode.removeprefix("container:")
    raise RuntimeError(f"{container} has no address on a Docker network")


def _srlinux_lab(stack: ExitStack, args: argparse.Namespace, run_id: str) -> dict[str, str]:
    workdir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="hegemony-it-clab-")))
    topology = workdir / CLAB_TOPOLOGY.name
    topology.write_text(CLAB_TOPOLOGY.read_text())
    lab = f"hegemony-it-{run_id}"
    env = {"HEGEMONY_IT_LAB": lab, "HEGEMONY_IT_SRLINUX_IMAGE": args.image or SRLINUX_IMAGE}

    def destroy() -> None:
        try:
            _clab(
                workdir, args.clab_image, "destroy", "--topo", topology.name, "--cleanup", env=env
            )
        except subprocess.CalledProcessError:
            print("containerlab destroy failed; removing the lab's containers", flush=True)
            _quiet("rm", "--force", f"clab-{lab}-srl1")

    stack.callback(destroy)
    print(f"Deploying {env['HEGEMONY_IT_SRLINUX_IMAGE']} with {args.clab_image}", flush=True)
    _clab(workdir, args.clab_image, "deploy", "--topo", topology.name, env=env)
    node = f"clab-{lab}-srl1"
    address = _container_address(node)
    _wait_ssh_banner(address, 22, args.startup_timeout, node)
    # SSH answers before the management server has loaded the configuration.
    _wait_exec(node, "sr_cli -d 'info from running /system information'", args.startup_timeout)
    _wait_ssh_banner(address, 830, args.startup_timeout, node)
    _wait_port(address, SRLINUX_GNMI_PORT, args.startup_timeout, node)
    # The lab CA that signed the node's certificate (clab-<lab>/.tls/ca/ca.pem).
    # containerlab wrote it as root, so it is read through containerlab's image.
    ca_pem = _docker(
        "run", "--rm", "--volume", f"{workdir}:{workdir}", "--entrypoint", "sh",
        args.clab_image, "-c", 'find "$1" -path "*/.tls/*" -name ca.pem -exec cat {} +',
        "sh", str(workdir / f"clab-{lab}"),
        capture=True,
    )  # fmt: skip
    if "BEGIN CERTIFICATE" not in ca_pem:
        raise RuntimeError(f"containerlab wrote no lab CA (ca.pem) under {workdir}")
    image = env["HEGEMONY_IT_SRLINUX_IMAGE"]
    return {
        "SRLINUX_CONTAINER": node,
        "SRLINUX_IMAGE": image,
        "SRLINUX_VERSION": image.rpartition(":")[2],
        "SRLINUX_HOST": address,
        "SRLINUX_USERNAME": SRLINUX_USER,
        "SRLINUX_PASSWORD": SRLINUX_PASSWORD,
        "SRLINUX_GNMI_PORT": str(SRLINUX_GNMI_PORT),
        "SRLINUX_GNMI_INSECURE_PORT": str(SRLINUX_GNMI_INSECURE_PORT),
        "SRLINUX_GNMI_CA": ca_pem,
    }


LABS = {"network": _network_lab, "runners": _runners_lab, "srlinux": _srlinux_lab}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("suite", choices=sorted(LABS))
    parser.add_argument(
        "--netlab-image", help="a netlab image already built (default: build tests' netlab)"
    )
    parser.add_argument("--netconf-image", default=NETCONF_IMAGE, help="the netopeer2 image")
    parser.add_argument(
        "--build-runner-images",
        action="store_true",
        help="runners: build images/ansible-runner and images/opentofu-runner and test those",
    )
    parser.add_argument(
        "--ansible-image", help="runners: the ansible-runner image to test (pullable)"
    )
    parser.add_argument(
        "--tofu-image", help="runners: the opentofu-runner image to test (pullable)"
    )
    parser.add_argument("--image", help=f"srlinux: the SR Linux image (default {SRLINUX_IMAGE})")
    parser.add_argument("--clab-image", default=CLAB_IMAGE, help="srlinux: the containerlab image")
    parser.add_argument(
        "--startup-timeout", type=float, default=300.0, help="srlinux: seconds to wait for SSH"
    )
    argv = sys.argv[1:] if argv is None else argv
    pytest_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, pytest_args = argv[:split], argv[split + 1 :]
    args = parser.parse_args(argv)

    run_id = uuid.uuid4().hex[:8]
    with ExitStack() as stack:
        variables = LABS[args.suite](stack, args, run_id)
        test_env = {**os.environ, **{f"HEGEMONY_IT_{k}": v for k, v in variables.items()}}
        if "DOCKER_HOST" in variables:
            test_env["DOCKER_HOST"] = variables["DOCKER_HOST"]
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                SUITE_TESTS[args.suite],
                "-v",
                "--tb=short",
                *pytest_args,
            ],
            cwd=ROOT,
            env=test_env,
            check=False,
        )
        return result.returncode


if __name__ == "__main__":
    sys.exit(main())
