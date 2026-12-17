# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A scrapli channel that sends a command and its Enter in one write.

scrapli types a command, waits until the device has echoed it, and only then
sends Enter. A CLI that redraws the line while you type (Nokia SR Linux
reformats and recolours it) can still be redrawing when that Enter arrives,
and then runs a garbled line: SR Linux turned ``location`` into
``llocation`` and refused it. netmiko sends the command and Enter together,
and never hit this. :class:`OneWriteChannel` does the same for scrapli:
the device reads the whole line, Enter included, before it acts on any of it.
"""

from __future__ import annotations

import re
from io import BytesIO

from scrapli.channel import AsyncChannel
from scrapli.decorators import timeout_wrapper
from scrapli.helper import output_roughly_contains_input


class OneWriteChannel(AsyncChannel):
    """scrapli's channel, with each command and its Enter sent in one write.

    Only ``send_input`` changes: it serves ``send_command``, ``send_configs``
    and the privilege changes around them. An eager ``send_input`` (scrapli
    reads no output for it) keeps scrapli's own way, so no output is read
    ahead and lost.
    """

    def _holds_input(self, processed_input: bytes, buf: bytes) -> bool:
        """Whether ``buf`` holds the echo of ``processed_input``: scrapli's test."""
        if self._base_channel_args.comms_roughly_match_inputs:
            return output_roughly_contains_input(input_=processed_input, output=buf)
        return processed_input in b"".join(buf.lower().replace(b"\x08", b"").split())

    async def _send_line(self, channel_input: str) -> bytes:
        """Send the command and Enter at once; return what came after the echo.

        The echo is read off the channel as scrapli reads it, but with Enter
        already sent, the same read can carry output and even the next prompt.
        That part is returned, so the caller's read to the prompt starts with it.
        """
        self.write(channel_input=channel_input + self._base_channel_args.comms_return_char)
        processed_input = b"".join(channel_input.encode().lower().split())
        buf = b""
        if not processed_input:
            return buf
        while not self._holds_input(processed_input, buf):
            buf += await self.read()
        # The shortest start of buf that holds the whole echo; holding it only
        # grows with length, so a binary search finds where the echo ends.
        low, high = 1, len(buf)
        while low < high:
            middle = (low + high) // 2
            if self._holds_input(processed_input, buf[:middle]):
                high = middle
            else:
                low = middle + 1
        return buf[low:]

    async def _read_to_prompt_from(self, buf: bytes) -> bytes:
        """Read until the prompt, looking in ``buf`` first.

        scrapli's ``_read_until_prompt`` reads before it looks, so it would wait
        for a second prompt when ``buf`` already ends with one.
        """
        pattern = self._get_prompt_pattern(
            class_pattern=self._base_channel_args.comms_prompt_pattern
        )
        read_buf = BytesIO()
        read_buf.write(buf)
        while not re.search(pattern=pattern, string=self._process_read_buf(read_buf=read_buf)):
            read_buf.seek(0, 2)
            read_buf.write(await self.read())
        return read_buf.getvalue()

    @timeout_wrapper
    async def send_input(
        self,
        channel_input: str,
        *,
        strip_prompt: bool = True,
        eager: bool = False,
        eager_input: bool = False,
    ) -> tuple[bytes, bytes]:
        """scrapli's ``send_input``, with the command and Enter in one write."""
        if eager or eager_input:
            return await super().send_input(
                channel_input, strip_prompt=strip_prompt, eager=eager, eager_input=eager_input
            )
        self._pre_send_input(channel_input=channel_input)
        self.logger.info("sending channel input: %s; strip_prompt: %s", channel_input, strip_prompt)
        async with self._channel_lock():
            buf = await self._read_to_prompt_from(await self._send_line(channel_input))
        return buf, self._process_output(buf=buf, strip_prompt=strip_prompt)
