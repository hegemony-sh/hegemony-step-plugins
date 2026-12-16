#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Feed the NETCONF client what a device sends: framing, a hello and a reply.

Raw seeds are the device's byte stream: a hello framed with ``]]>]]>``, then
the reply to ``<get-config>``, framed the same way or in base:1.1 chunks. The
client may only fail on it with ``NetconfError``, and a reply it accepts must
have the request's message-id, or none, and ``<data>`` taken from its own text.

Every input also builds a valid exchange whose result is known: a hello with
random capabilities, then a reply read in random pieces, framed whole or in
random chunks, optionally after a notification. Its ``<data>`` sits after a
deeper decoy ``<data>`` and holds a fragment with decoy tags in comments,
CDATA, processing instructions and quoted attributes. The client must return
exactly that fragment, the prefixes declared above it, its warnings and its
errors.
"""

import asyncio
import string
import sys
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

import atheris

with atheris.instrument_imports(include=["hegemony_steps_netconf"]):
    from hegemony_steps_netconf.client import (
        BASE_NS,
        CAP_BASE_10,
        CAP_BASE_11,
        EOM,
        NetconfError,
        NetconfSession,
        Reply,
        RpcFailed,
        canonical_xml,
        inherited_prefixes,
    )

LOOP = asyncio.new_event_loop()
NAMES = ["data", "config", "interface", "name", "a:data", "a:config", "b:x", "b:data"]
#: Attributes whose quoted values hold what an unquoted scan reads as a tag's end.
ATTRIBUTES = ["", ' k="/>"', " k='a>b'", " k='\"/>' j=\"'\"", '\n\tk = "x"']
#: Text that looks like markup or framing, for comments, CDATA and instructions.
DECOYS = ["<data>", "</data>", "<a:data/>", "\n##\n", "\n#5\n", "&amp;", ""]
#: What a namespace URI is written with (RFC 3986). Not a space or a brace:
#: minidom and ElementTree take those for the separator of namespace and name.
URI_CHARS = string.ascii_letters + string.digits + "-._~:/?#[]@!$&'()*+,;=%"
#: The ranges of XML 1.0 characters the generator uses.
LAST_BMP_BEFORE_SURROGATES = chr(0xD7FF)
FIRST_BMP_AFTER_SURROGATES = chr(0xE000)
LAST_BMP_CHARACTER = chr(0xFFFD)


class Channel:
    """The host's byte channel: reads hand out ``stream`` in pieces of ``sizes``."""

    def __init__(self, stream: bytes, sizes: list[int]) -> None:
        self.stream = stream
        self.sizes = sizes
        self.reads = 0
        self.written: list[bytes] = []

    async def read(self, max_bytes: int = 65536) -> bytes:
        size = min(max_bytes, self.sizes[self.reads % len(self.sizes)])
        self.reads += 1
        piece, self.stream = self.stream[:size], self.stream[size:]
        return piece

    async def write(self, data: bytes) -> None:
        self.written.append(data)

    async def close(self) -> None:
        pass


async def _exchange(channel: Channel) -> tuple[NetconfSession, Reply]:
    session = NetconfSession(channel, timeout=5.0)
    await session.hello()
    return session, await session.get_config("running")


def exchange(stream: bytes, sizes: list[int]) -> tuple[NetconfSession, Channel, Reply]:
    channel = Channel(stream, sizes)
    session, reply = LOOP.run_until_complete(_exchange(channel))
    return session, channel, reply


def xml_chars(fdp: atheris.FuzzedDataProvider, limit: int) -> str:
    """Characters XML 1.0 allows, unescaped; no CR (parsers rewrite it)."""
    return "".join(
        char
        for char in fdp.ConsumeUnicodeNoSurrogates(limit)
        if char in "\t\n"
        or " " <= char <= LAST_BMP_BEFORE_SURROGATES
        or FIRST_BMP_AFTER_SURROGATES <= char <= LAST_BMP_CHARACTER
    )


def fragment(fdp: atheris.FuzzedDataProvider, depth: int) -> tuple[str, bool]:
    """A data fragment, and whether it holds an element."""
    pieces = []
    has_element = False
    for _ in range(fdp.ConsumeIntInRange(0, 3)):
        kind = fdp.ConsumeIntInRange(0, 4)
        decoy = fdp.PickValueInList(DECOYS)
        if kind == 0:
            has_element = True
            name = fdp.PickValueInList(NAMES)
            attributes = fdp.PickValueInList(ATTRIBUTES)
            if depth < 3 and fdp.ConsumeBool():
                inner, _ = fragment(fdp, depth + 1)
                pieces.append(f"<{name}{attributes}>{inner}</{name}>")
            else:
                pieces.append(f"<{name}{attributes}/>")
        elif kind == 1:
            pieces.append(escape(xml_chars(fdp, 8)))
        elif kind == 2:
            pieces.append(f"<!--{decoy}-->")
        elif kind == 3:
            pieces.append(f"<![CDATA[{decoy}]]>")
        else:
            pieces.append(f"<?pi {decoy}?>")
    return "".join(pieces), has_element


def frame(message: str, chunked: bool, fdp: atheris.FuzzedDataProvider) -> bytes:
    payload = message.encode("utf-8")
    if not chunked:
        return payload + EOM
    framed = b""
    while payload:
        size = fdp.ConsumeIntInRange(1, max(1, len(payload)))
        framed += b"\n#%d\n" % size + payload[:size]
        payload = payload[size:]
    return framed + b"\n##\n"


def check_generated(fdp: atheris.FuzzedDataProvider) -> None:
    chunked = fdp.ConsumeBool()
    capabilities = [CAP_BASE_10] + ([CAP_BASE_11] if chunked else [])
    capabilities += ["urn:x:" + xml_chars(fdp, 16) for _ in range(fdp.ConsumeIntInRange(0, 3))]
    session_id = str(fdp.ConsumeIntInRange(1, 2**32))
    hello = (
        f'<?xml version="1.0" encoding="UTF-8"?><hello xmlns="{BASE_NS}"><capabilities>'
        + "".join(f"<capability>\n  {escape(item)}\n</capability>" for item in capabilities)
        + f"</capabilities><session-id> {session_id} </session-id></hello>"
    )
    stream = frame(hello, False, fdp)
    if fdp.ConsumeBool():
        notification = (
            '<notification xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0">'
            "<eventTime>2026-01-01T00:00:00Z</eventTime><rpc-reply/></notification>"
        )
        stream += frame(notification, chunked, fdp)

    # The prefixes a and b, and the default namespace, on <rpc-reply> or <data>.
    namespaces = {"": BASE_NS}
    on_reply = on_data = ""
    for prefix in ("a", "b"):
        uri = "urn:" + "".join(URI_CHARS[byte % len(URI_CHARS)] for byte in fdp.ConsumeBytes(12))
        namespaces[prefix] = uri
        declaration = f' xmlns:{prefix}="{escape(uri)}"'
        if fdp.ConsumeBool():
            on_reply += declaration
        else:
            on_data += declaration
    if fdp.ConsumeBool():
        namespaces[""] = "urn:default"
        on_data += ' xmlns="urn:default"'
    data_tag = fdp.PickValueInList(["data", "a:data"])
    content, has_element = fragment(fdp, 0)

    warnings = [xml_chars(fdp, 12) for _ in range(fdp.ConsumeIntInRange(0, 2))]
    errors = [xml_chars(fdp, 12) for _ in range(fdp.ConsumeIntInRange(0, 2) // 2)]
    reply = (
        fdp.PickValueInList(["", "<!-- <data>decoy</data> -->", '<?xml version="1.0"?>'])
        + f'<rpc-reply xmlns="{BASE_NS}" message-id="1" k="/>"{on_reply}>'
        + "".join(
            f"<rpc-error><error-severity>{severity}</error-severity>"
            f"<error-message>{escape(message)}</error-message></rpc-error>"
            for severity, messages in (("warning", warnings), ("error", errors))
            for message in messages
        )
        + '<m:meta xmlns:m="urn:m"><data><decoy/></data></m:meta>'
        + f"<{data_tag}{on_data}>{content}</{data_tag}><data><second/></data></rpc-reply>"
    )
    stream += frame(reply, chunked, fdp)
    sizes = [fdp.ConsumeIntInRange(1, 1 << fdp.ConsumeIntInRange(0, 12)) for _ in range(3)]

    expected_capabilities = {item.strip() for item in capabilities}
    try:
        session, channel, result = exchange(stream, sizes)
    except RpcFailed as exc:
        assert [error.message for error in exc.errors] == [m.strip() for m in errors], exc
        return
    assert not errors, errors
    assert session.capabilities == expected_capabilities, session.capabilities
    assert session.session_id == session_id
    assert session.supports(CAP_BASE_11) == chunked
    # The request after the hello is framed as the hello negotiated.
    assert channel.written[-1].startswith(b"\n#") == chunked
    assert [warning.message for warning in result.warnings] == [m.strip() for m in warnings]
    assert result.data() == content, (reply, result.data())
    assert inherited_prefixes(result.text, "rpc-reply", "data") == namespaces
    if has_element:
        # The fragment means the same on its own, with the prefixes declared above it.
        assert canonical_xml(content, namespaces) is not None, content
        ET.fromstring(f"<root>{result.pretty_data()}</root>")


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    check_generated(fdp)

    stream = data[:16384]
    try:
        _session, _channel, reply = exchange(stream, [fdp.ConsumeIntInRange(1, 4096)])
    except NetconfError:
        return
    assert reply.element.get("message-id") in (None, "1")
    assert reply.data() in reply.text
    reply.pretty_data()
    reply.canonical_data()


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
