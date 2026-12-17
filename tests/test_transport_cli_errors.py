# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests for the CLI error vocabulary the netmiko and scrapli transports share.

Cisco-style error lines fail a command on any device. SR Linux's own lines
(``Parsing error:``, ``Error:``) fail it only on an SR Linux device, so the
same words elsewhere stay output.
"""

from __future__ import annotations

import pytest

from hegemony_transport_support.cli_errors import detect_cli_error

#: What SR Linux printed for a word it did not know (seen on the device).
SRLINUX_PARSING_ERROR = (
    "A:admin@srl1# set / system information llocation x\n"
    "Parsing error: Unknown token 'llocation'. Options are ['contact', 'location']\n"
    "\n--{ candidate private private-admin }--[  ]--\nA:admin@srl1#"
)


def test_a_cisco_error_fails_a_command_on_any_device():
    output = "        ^\n% Invalid input detected at '^' marker."
    for platform in (None, "ios-xe", "srlinux"):
        assert detect_cli_error(output, platform) == "% Invalid input detected at '^' marker."


@pytest.mark.parametrize("platform", ["srlinux", "nokia_srl"])
def test_sr_linux_error_lines_fail_a_command_on_sr_linux(platform):
    assert detect_cli_error(SRLINUX_PARSING_ERROR, platform) == (
        "Parsing error: Unknown token 'llocation'. Options are ['contact', 'location']"
    )
    assert detect_cli_error("Error: Path is not valid\nA:admin@srl1#", platform) == (
        "Error: Path is not valid"
    )


def test_a_red_sr_linux_error_line_is_still_seen():
    output = "\x1b[0;31mParsing error: Unknown token 'x'.\x1b[0m\nA:admin@srl1#"
    assert detect_cli_error(output, "srlinux") == "Parsing error: Unknown token 'x'."


def test_sr_linux_words_elsewhere_are_output():
    # The same words on another platform, or not at the start of a line.
    assert detect_cli_error(SRLINUX_PARSING_ERROR, "ios-xe") is None
    assert detect_cli_error(SRLINUX_PARSING_ERROR, None) is None
    assert detect_cli_error("  description Error: none\nA:admin@srl1#", "srlinux") is None
    assert detect_cli_error("", "srlinux") is None
