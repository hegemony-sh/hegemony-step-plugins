# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Plain text as Atlassian Document Format (ADF), the rich text REST API v3 takes.

A blank line starts a new paragraph, and a single line break stays a line
break inside its paragraph. A flow author who wants headings, lists or
mentions passes an ADF document (a JSON object with ``"type": "doc"``)
instead, and it is sent as written.
"""

from __future__ import annotations

import json
import re
from typing import Any

_PARAGRAPH_BREAK = re.compile(r"\n[ \t]*\n+")


def is_adf(value: Any) -> bool:
    """Whether ``value`` is an ADF document (``{"type": "doc", ...}``)."""
    return isinstance(value, dict) and value.get("type") == "doc"


def text_to_adf(text: str) -> dict[str, Any]:
    """``text`` as an ADF document: paragraphs, with hard breaks for single line breaks."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    content: list[dict[str, Any]] = []
    for block in _PARAGRAPH_BREAK.split(normalized) if normalized.strip() else []:
        nodes: list[dict[str, Any]] = []
        for index, line in enumerate(block.split("\n")):
            if index:
                nodes.append({"type": "hardBreak"})
            if line:
                nodes.append({"type": "text", "text": line})
        content.append({"type": "paragraph", "content": nodes})
    return {"type": "doc", "version": 1, "content": content}


def rich_text(field_name: str, value: Any) -> dict[str, Any] | None:
    """A rich-text setting as ADF: text is converted, an ADF document is kept.

    Text that is a JSON ADF document (a template that renders one) is read as
    that document. Empty gives None. Raises ``ValueError`` for anything else.
    """
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
            if is_adf(parsed):
                return parsed
        return text_to_adf(value)
    if is_adf(value):
        return value
    raise ValueError(f'\'{field_name}\' must be text or an ADF document ({{"type": "doc"}})')


def adf_to_text(value: Any) -> str:
    """The plain text of an ADF document (or of any node), paragraphs on their own lines."""
    if isinstance(value, str):
        return value
    if not isinstance(value, dict):
        return ""
    if value.get("type") == "text":
        return str(value.get("text") or "")
    if value.get("type") == "hardBreak":
        return "\n"
    children = value.get("content")
    if not isinstance(children, list):
        return ""
    joiner = "\n" if value.get("type") == "doc" else ""
    return joiner.join(adf_to_text(child) for child in children)


__all__ = ["adf_to_text", "is_adf", "rich_text", "text_to_adf"]
