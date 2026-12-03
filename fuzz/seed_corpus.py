# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Generate readable seeds, including large boundary cases, into a corpus root."""

import hashlib
import sys
from pathlib import Path

HELLO = (
    '<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>'
    "<capability>urn:ietf:params:netconf:base:1.0</capability>{}"
    "</capabilities><session-id>4</session-id></hello>]]>]]>"
)
HELLO_10 = HELLO.format("")
HELLO_11 = HELLO.format("<capability>urn:ietf:params:netconf:base:1.1</capability>")
REPLY = (
    '<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1" '
    'xmlns:if="urn:ietf:params:xml:ns:yang:ietf-interfaces">'
    "<data><if:interfaces><if:interface><if:name>ge-0/0/0</if:name>"
    "</if:interface></if:interfaces></data></rpc-reply>"
)


def chunked(message: str, size: int = 4096) -> str:
    """``message`` in base:1.1 chunks of at most ``size`` bytes (ASCII only)."""
    chunks = [message[start : start + size] for start in range(0, len(message), size)]
    return "".join(f"\n#{len(chunk)}\n{chunk}" for chunk in chunks) + "\n##\n"


SEEDS = {
    "dockerfile_base_images_fuzzer": [
        "FROM alpine\n",
        "ARG VERSION=3.20\nFROM alpine:${VERSION} AS base\nFROM busybox\nCOPY --from=base /x /y\n",
        "FROM alpine\nCOPY --from=² /x /y\n",
        "FROM alpine\nRUN --mount=from=² true\n",
        "FROM alpine\nCOPY --from=" + "9" * 5000 + " /x /y\n",
        "FROM alpine\nRUN --mount=from=" + "9" * 5000 + " true\n",
        "FROM alpine\nFROM busybox\nCOPY --from=" + "0" * 5000 + " /x /y\n",
        "FROM --platform=linux/arm64 alpine AS arm\nFROM alpine\nCOPY --from=arm /x /y\n",
    ],
    "netconf_fuzzer": [
        HELLO_10 + REPLY + "]]>]]>",
        HELLO_11 + chunked(REPLY),
        HELLO_11 + chunked(REPLY, 7),
        HELLO_11 + chunked('<notification xmlns="urn:n"/>') + chunked(REPLY),
        HELLO_11
        + chunked(
            REPLY.replace(
                "<data>",
                "<rpc-error><error-tag>in-use</error-tag>"
                "<error-severity>error</error-severity></rpc-error><data>",
            )
        ),
        HELLO_11 + chunked(REPLY.replace('message-id="1"', 'message-id="2"')),
        HELLO_11 + "\n#4294967296\n<",
        HELLO_11 + "\n#01\n<\n##\n",
        HELLO_11 + "\n#" + "9" * 5000 + "\n",
        '<!DOCTYPE hello [<!ENTITY a "aaaa">]><hello>&a;</hello>]]>]]>',
        '<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"/>]]>]]>',
        HELLO_10 + REPLY.replace("<data>", "<data><!-- </data> --><![CDATA[</data>]]>") + "]]>]]>",
        HELLO_10 + "<rpc-reply>" + "<data>" * 1100 + "]]>]]>",
    ],
}


def seed_corpus(root: Path) -> None:
    for name, seeds in SEEDS.items():
        directory = root / name
        directory.mkdir(parents=True, exist_ok=True)
        for seed in seeds:
            data = seed.encode("utf-8")
            (directory / hashlib.sha256(data).hexdigest()).write_bytes(data)


if __name__ == "__main__":
    seed_corpus(Path(sys.argv[1]))
