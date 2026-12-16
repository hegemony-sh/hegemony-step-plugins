#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Fuzz the SOCKS5 client: its ``socks_proxy`` setting and the proxy's replies.

Raw seeds are a ``socks_proxy`` value, a newline, then the bytes the proxy
sends during the handshake. Parsing and the handshake may only fail with
``SocksError``; a handshake that succeeds leaves the stream at the bytes the
proxy sent after its CONNECT reply, and a password goes on the wire only to a
proxy that chose username/password authentication.

Every input also builds a setting with a marked password, well-formed or
broken in a known way, and a proxy that answers per a reference model of
RFC 1928 and RFC 1929. The parse must give back what was written or fail as
the model says, the handshake must end as the model says, and the password
never appears in an error: the setting is a resolved secret.
"""

import asyncio
import ipaddress
import sys
from urllib.parse import quote

import atheris

with atheris.instrument_imports(include=["hegemony_probe_net"]):
    from hegemony_probe_net.socks import (
        SocksError,
        SocksProxy,
        SocksTargetError,
        open_socks_connection,
        parse_socks_proxy,
    )

LOOP = asyncio.new_event_loop()
MARKER = "S3CR3T"
SCHEMES = ["socks5", "socks5h", "socks4", "http", "SOCKS5", "socks5:/", ""]
HOSTS = ["dind", "[fd00::1]", "10.0.0.1", "", "[]"]
PORTS = ["1080", "1", "65535", "0", "65536", "", "x", "1080/"]
DESTINATIONS = ["192.0.2.1", "2001:db8::1", "router_1.lab", "münchen.de", "a" * 64 + ".x"]
TARGET_KINDS = {3: "network_unreachable", 4: "no_route", 5: "connection_refused", 6: "timeout"}


class Writer:
    """What the client sends to the proxy."""

    def __init__(self) -> None:
        self.sent = b""

    def write(self, data: bytes) -> None:
        self.sent += data

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


class Proxy:
    """The proxy's side of one connection: it answers with ``script``."""

    script = b""
    writer = Writer()


async def _open_connection(host: str, port: int) -> tuple[asyncio.StreamReader, Writer]:
    reader = asyncio.StreamReader()
    reader.feed_data(Proxy.script)
    reader.feed_eof()
    Proxy.writer = Writer()
    return reader, Proxy.writer


# The client dials through asyncio; the fuzzer's proxy answers instead.
asyncio.open_connection = _open_connection  # type: ignore[assignment]


def handshake(proxy: SocksProxy, script: bytes, host: str, port: int) -> bytes:
    """The bytes the tunnel carries after a successful handshake."""
    Proxy.script = script

    async def run() -> bytes:
        reader, _writer = await open_socks_connection(proxy, host, port, timeout=5.0)
        return await reader.read()

    return LOOP.run_until_complete(run())


def check_parse(fdp: atheris.FuzzedDataProvider) -> None:
    scheme = fdp.PickValueInList(SCHEMES)
    separator = "://" if fdp.ConsumeBool() else ""
    host = fdp.PickValueInList(HOSTS)
    port = fdp.PickValueInList(PORTS)
    user = fdp.ConsumeUnicodeNoSurrogates(16) * fdp.ConsumeIntInRange(1, 20)
    password = MARKER + fdp.ConsumeUnicodeNoSurrogates(16) * fdp.ConsumeIntInRange(1, 20)
    if fdp.ConsumeBool():
        userinfo = f"{quote(user, safe='')}:{quote(password, safe='')}@"
    else:
        # As written: a password may hold @ / ? # and :, but % would be unquoted.
        user = user.replace(":", "").replace("%", "").replace("/", "")
        password = password.replace("%", "")
        userinfo = f"{user}:{password}@"
    value = f"{scheme}{separator}{userinfo}{host}:{port}"

    bare_host = host[1:-1] if host.startswith("[") else host
    valid = (
        scheme in ("socks5", "socks5h")
        and separator
        and bare_host
        and port.isdigit()
        and 1 <= int(port) <= 65535
        and not (user and (len(user.encode()) > 255 or len(password.encode()) > 255))
        # Whitespace at the ends is not part of the setting.
        and value == value.strip()
    )
    try:
        proxy = parse_socks_proxy(value)
    except SocksError as exc:
        assert MARKER not in str(exc), exc
        assert not valid, value
        return
    assert valid, value
    assert proxy == SocksProxy(bare_host, int(port), user or None, password, scheme == "socks5h")


def check_handshake(fdp: atheris.FuzzedDataProvider) -> None:
    """A proxy following a reference model, and the outcome the client must report."""
    credentials = fdp.ConsumeBool()
    password = MARKER + fdp.ConsumeUnicodeNoSurrogates(8)
    proxy = SocksProxy(
        host="dind",
        port=1080,
        username="user" if credentials else None,
        password=password if credentials else None,
        remote_dns=fdp.ConsumeBool(),
    )
    destination = fdp.PickValueInList(DESTINATIONS)
    destination_port = fdp.ConsumeIntInRange(0, 65535)
    try:
        address = ipaddress.ip_address(destination)
        atyp, encoded = (1 if address.version == 4 else 4), address.packed
    except ValueError:
        if not proxy.remote_dns:
            # A name would be resolved locally; the fuzzer stays offline.
            destination, atyp, encoded = "192.0.2.1", 1, bytes([192, 0, 2, 1])
        else:
            try:
                encoded = destination.encode("idna")
            except UnicodeError:
                encoded = b""
            atyp, encoded = 3, bytes([len(encoded)]) + encoded

    version = fdp.PickValueInList([5, 5, 5, 4])
    method = fdp.PickValueInList([0, 2, 0xFF, fdp.ConsumeIntInRange(0, 255)])
    status = fdp.PickValueInList([0, 0, 1])
    reply_version = fdp.PickValueInList([5, 5, 5, 0])
    reply = fdp.PickValueInList([0, 0, 0, fdp.ConsumeIntInRange(1, 255)])
    bound_type = fdp.PickValueInList([1, 3, 4, fdp.ConsumeIntInRange(0, 255)])
    bound = {1: bytes(4), 4: bytes(16), 3: b"\x05proxy"}.get(bound_type, b"")
    tunneled = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 32))
    script = bytes([version, method])
    if credentials and version == 5 and method == 2:
        script += bytes([1, status])
    script += bytes([reply_version, reply, 0, bound_type]) + bound + b"\x04\x38" + tunneled
    cut = fdp.ConsumeIntInRange(0, len(script)) if fdp.ConsumeBool() else len(script)
    script = script[:cut]

    # The outcome, and how many bytes of the script the client reads for it.
    wanted = 2
    expected: str | None = None
    if version != 5 or method == 0xFF:
        expected = "SocksError"
    elif credentials:
        if method != 2:
            expected = "SocksError"
        else:
            wanted += 2
            if status != 0:
                expected = "SocksError"
    elif method != 0:
        expected = "SocksError"
    if expected is None and destination.startswith("a" * 64):
        expected = "SocksError"  # no DNS name: nothing reaches the proxy
    if expected is None:
        wanted += 4
        if reply_version != 5:
            expected = "SocksError"
        elif reply != 0:
            expected = TARGET_KINDS.get(reply, "SocksError")
        elif bound_type not in (1, 3, 4):
            expected = "SocksError"
        else:
            wanted += len(bound) + 2
    if cut < wanted:
        expected = "SocksError"  # the proxy closed the connection mid-reply

    try:
        rest = handshake(proxy, script, destination, destination_port)
    except SocksTargetError as exc:
        assert expected == exc.error_kind, (expected, exc)
        assert MARKER not in str(exc)
    except SocksError as exc:
        assert expected == "SocksError", (expected, exc)
        assert MARKER not in str(exc)
    else:
        assert expected is None, expected
        # Exactly the CONNECT reply was consumed; the rest is the target's.
        assert rest == script[wanted:], (script, rest)
    sent = Proxy.writer.sent
    # With credentials, only username/password is ever offered.
    assert sent[:3] == (b"\x05\x01\x02" if credentials else b"\x05\x01\x00"), sent
    if MARKER.encode() in sent:
        assert credentials and version == 5 and method == 2, sent
        assert sent[3:5] == b"\x01\x04"
    if expected is None or expected in TARGET_KINDS.values():
        request = b"\x05\x01\x00" + bytes([atyp]) + encoded + destination_port.to_bytes(2, "big")
        assert sent.endswith(request), (sent, request)


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    check_parse(fdp)
    check_handshake(fdp)

    value, _, script = data[:16384].partition(b"\n")
    try:
        proxy = parse_socks_proxy(value.decode("utf-8", errors="replace"))
    except SocksError:
        proxy = SocksProxy("dind", 1080, "user", MARKER, remote_dns=True)
    try:
        # A name only where the proxy resolves it: socks5:// resolves locally,
        # and a fuzz run must not wait on the runner's DNS.
        rest = handshake(proxy, script, "router.lab" if proxy.remote_dns else "192.0.2.22", 22)
    except SocksError:
        return
    assert script.endswith(rest)
    # Credentials follow the greeting only when the proxy chose username/password.
    if Proxy.writer.sent[3:4] == b"\x01":
        assert script[:2] == b"\x05\x02"


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
