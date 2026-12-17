# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""How the CLI transports tell a device error in a command's output.

The netmiko and scrapli transports share this one vocabulary, so a step sees
the same failure whichever transport ran the command. The Cisco-style lines
count for every device, as they always have. A platform's own lines count
only for that platform, so a word that is an error on one CLI (SR Linux
starts its errors with ``Error:``) does not fail a command whose output
merely contains it on another.
"""

from __future__ import annotations

import re

#: Lines that mean a command failed on any device (Cisco IOS and alike).
CISCO_ERROR_PATTERNS = (
    "% Invalid input detected",
    "% Incomplete command",
    "% Ambiguous command",
    "% Unknown command",
    "% Bad IP address",
    "% Invalid range",
    "% Permission denied",
    "% Access denied",
    "% Authorization failed",
    "% This command is not authorized",
    "% Error in authentication",
    "% Interface does not exist",
    "Command rejected",
    "Command authorization failed",
    "Invalid input:",
    "Translating",  # DNS lookup for invalid command
)

#: Inventory platform names of Nokia SR Linux (``nokia_srl`` is netmiko's).
SRLINUX_PLATFORMS = frozenset({"srlinux", "nokia_srl"})

#: How SR Linux's CLI starts the line that refuses a command: ``Parsing
#: error:`` for a line it cannot parse (an unknown word, a value out of
#: range), ``Error:`` for one it parsed but could not carry out.
SRLINUX_ERROR_PREFIXES = ("Parsing error:", "Error:")

#: Terminal escape sequences (SR Linux colours its errors red).
_ESCAPES = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def detect_cli_error(output: str, platform: str | None = None) -> str | None:
    """The line of ``output`` that says the command failed, or ``None``.

    ``platform`` is the device's inventory platform; it adds that platform's
    own error lines to the Cisco-style ones.
    """
    if not output:
        return None
    for pattern in CISCO_ERROR_PATTERNS:
        if pattern in output:
            for line in output.splitlines():
                if pattern in line:
                    return line.strip()
            return pattern
    if platform in SRLINUX_PLATFORMS:
        for line in output.splitlines():
            text = _ESCAPES.sub("", line).strip()
            if text.startswith(SRLINUX_ERROR_PREFIXES):
                return text
    return None
