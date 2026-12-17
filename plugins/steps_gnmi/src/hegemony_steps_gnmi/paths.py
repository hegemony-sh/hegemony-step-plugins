# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""gNMI path strings: ``/interfaces/interface[name=Ethernet1]/config``.

The text form follows the gNMI path conventions (openconfig
``gnmi-path-conventions.md``):

- elements are separated by ``/``; a leading ``/`` is optional;
- an element may carry keys, each ``[name=value]``;
- inside a key value ``/`` needs no escape, and ``]`` and ``\\`` are written
  ``\\]`` and ``\\\\``; in an element name ``/``, ``[``, ``]``, ``=`` and ``\\``
  are escaped the same way;
- a key value may instead be a JSON string in double quotes
  (``[name="Ethernet1/1"]``), which is what ``{{ value | tojson }}`` renders:
  inside the quotes JSON's escapes apply, so a rendered value cannot end the
  key early or add elements;
- an origin is written before the path as ``origin:/path``
  (``openconfig:/interfaces``). ``/oc-if:interfaces`` is an element with a
  module prefix, not an origin, because the text starts with ``/``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from . import messages

#: Longest path text a step accepts.
MAX_PATH_CHARS = 4096


_JSON = json.JSONDecoder()


class PathError(ValueError):
    """A path string that is not a valid gNMI path."""


@dataclass(frozen=True)
class GnmiPath:
    """A parsed path: its origin and its elements with their keys."""

    origin: str = ""
    elems: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = field(default=())

    def to_proto(self) -> Any:
        path = messages.Path()
        if self.origin:
            path.origin = self.origin
        for name, keys in self.elems:
            elem = path.elem.add()
            elem.name = name
            for key, value in keys:
                elem.key[key] = value
        return path

    def __str__(self) -> str:
        return format_path(self)


def parse_path(text: str) -> GnmiPath:
    """Parse ``text`` into a :class:`GnmiPath`. Raises :class:`PathError`."""
    if not isinstance(text, str):
        raise PathError("a path must be text")
    raw = text.strip()
    if not raw:
        raise PathError("a path is empty; write / for the root")
    if len(raw) > MAX_PATH_CHARS:
        raise PathError(f"a path is longer than {MAX_PATH_CHARS} characters")
    origin = ""
    if not raw.startswith("/"):
        head, sep, rest = raw.partition(":/")
        if sep and head and all(ch not in head for ch in "/[]\\=") and _is_origin(head):
            origin, raw = head, "/" + rest
    elems: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    position = 0
    length = len(raw)
    if raw.startswith("/"):
        position = 1
    while position < length:
        name, position = _read_name(raw, position)
        keys: dict[str, str] = {}
        while position < length and raw[position] == "[":
            key, value, position = _read_key(raw, position, name)
            if key in keys:
                raise PathError(f"element {name!r} names key {key!r} twice")
            keys[key] = value
        if not name:
            raise PathError("a path has an empty element (two slashes in a row)")
        elems.append((name, tuple(sorted(keys.items()))))
        if position < length:
            if raw[position] != "/":
                raise PathError(f"unexpected {raw[position]!r} after element {name!r}")
            position += 1  # a trailing slash ends the loop here
    return GnmiPath(origin=origin, elems=tuple(elems))


def _is_origin(head: str) -> bool:
    return all(ch.isalnum() or ch in "-_." for ch in head)


def _read_name(raw: str, position: int) -> tuple[str, int]:
    out: list[str] = []
    while position < len(raw):
        ch = raw[position]
        if ch == "\\":
            if position + 1 >= len(raw):
                raise PathError("a path ends with a lone backslash")
            out.append(raw[position + 1])
            position += 2
            continue
        if ch in "/[":
            break
        if ch == "]":
            raise PathError("a ']' without its '[' (escape it as \\])")
        if ch.isspace():
            raise PathError(f"element {''.join(out)!r} is followed by a space")
        out.append(ch)
        position += 1
    return "".join(out).strip(), position


def _read_key(raw: str, position: int, elem: str) -> tuple[str, str, int]:
    position += 1  # the "["
    key: list[str] = []
    while True:
        if position >= len(raw):
            raise PathError(f"a key of element {elem!r} has no '=' or ']'")
        ch = raw[position]
        if ch == "=":
            position += 1
            break
        if ch in "[]/":
            raise PathError(f"a key of element {elem!r} has no '=value'")
        key.append(ch)
        position += 1
    if position < len(raw) and raw[position] == '"':
        try:
            decoded, end = _JSON.raw_decode(raw, position)
        except json.JSONDecodeError:
            raise PathError(
                f"the quoted value of key {''.join(key).strip()!r} of element {elem!r} "
                "is not a JSON string"
            ) from None
        if not isinstance(decoded, str):  # pragma: no cover - a '"' starts a string
            raise PathError(f"the value of key {''.join(key).strip()!r} is not a string")
        if end >= len(raw) or raw[end] != "]":
            raise PathError(
                f"the quoted value of key {''.join(key).strip()!r} of element {elem!r} "
                "must be followed by ']'"
            )
        name = "".join(key).strip()
        if not name:
            raise PathError(f"a key of element {elem!r} has no name")
        return name, decoded, end + 1
    value: list[str] = []
    while True:
        if position >= len(raw):
            raise PathError(f"the key {''.join(key)!r} of element {elem!r} has no closing ']'")
        ch = raw[position]
        if ch == "\\":
            if position + 1 >= len(raw):
                raise PathError("a path ends with a lone backslash")
            value.append(raw[position + 1])
            position += 2
            continue
        if ch == "]":
            position += 1
            break
        value.append(ch)
        position += 1
    name = "".join(key).strip()
    if not name:
        raise PathError(f"a key of element {elem!r} has no name")
    return name, "".join(value), position


def _escape_name(name: str) -> str:
    for ch in "\\/[]=":
        name = name.replace(ch, "\\" + ch)
    return name


def _escape_value(value: str) -> str:
    if value.startswith('"'):
        # Unquoted, the parser would read a leading quote as a JSON string.
        return json.dumps(value, ensure_ascii=False)
    return value.replace("\\", "\\\\").replace("]", "\\]")


def format_path(path: GnmiPath) -> str:
    """The text form of ``path``; :func:`parse_path` reads it back unchanged."""
    parts = []
    for name, keys in path.elems:
        text = _escape_name(name)
        for key, value in keys:
            text += f"[{key}={_escape_value(value)}]"
        parts.append(text)
    body = "/" + "/".join(parts)
    return f"{path.origin}:{body}" if path.origin else body


def path_from_proto(path: object, *, prefix: object | None = None) -> str:
    """The text form of a received ``gnmi.Path``, ``prefix`` joined in front."""
    origin = ""
    elems: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    for part in (prefix, path):
        if part is None:
            continue
        origin = getattr(part, "origin", "") or origin
        proto_elems = list(getattr(part, "elem", ()))
        if proto_elems:
            for elem in proto_elems:
                elems.append((elem.name, tuple(sorted(dict(elem.key).items()))))
        else:
            # Very old devices send the deprecated string elements.
            elems.extend((name, ()) for name in getattr(part, "element", ()))
    return format_path(GnmiPath(origin=origin, elems=tuple(elems)))


def _template_end(text: str, position: int) -> int:
    """The position after the ``{{ ... }}`` template starting at ``position``."""
    end = text.find("}}", position + 2)
    return len(text) if end < 0 else end + 2


def scan_path(text: str, *, stop_at_equals: bool = False) -> tuple[list[tuple[int, int]], int]:
    """Where :func:`parse_path` would find each key value in ``text``, as written.

    Follows the parser's rules (escapes, a quoted JSON value, an unquoted
    value up to the first unescaped ``]``), with each ``{{ ... }}`` template
    read as one opaque token, since its text is replaced before parsing.
    Returns the ``(start, end)`` span of every key value, and with
    ``stop_at_equals`` the position of the first ``=`` outside the keys (else
    ``-1``). A path the parser would refuse is scanned as far as it goes.
    """
    spans: list[tuple[int, int]] = []
    position = 0
    length = len(text)
    while position < length:
        if text.startswith("{{", position):
            position = _template_end(text, position)
            continue
        ch = text[position]
        if ch == "\\":
            position += 2
            continue
        if ch == "=" and stop_at_equals:
            return spans, position
        if ch != "[":
            position += 1
            continue
        # A key: its name up to "=", then its value.
        position += 1
        while position < length and text[position] not in "=[]/":
            position += 1
        if position >= length or text[position] != "=":
            continue
        position += 1
        start = position
        if text.startswith("{{", position):
            position = _template_end(text, position)
        elif position < length and text[position] == '"':
            try:
                _, position = _JSON.raw_decode(text, position)
            except json.JSONDecodeError:
                position = _unquoted_value_end(text, position)
        else:
            position = _unquoted_value_end(text, position)
        spans.append((start, position))
        if position < length and text[position] == "]":
            position += 1
    return spans, -1


def _unquoted_value_end(text: str, position: int) -> int:
    """The position of the ``]`` that ends an unquoted key value (or the end)."""
    while position < len(text):
        if text.startswith("{{", position):
            position = _template_end(text, position)
            continue
        ch = text[position]
        if ch == "\\":
            position += 2
            continue
        if ch == "]":
            return position
        position += 1
    return position


def split_assignment(line: str) -> tuple[str, str]:
    """Split ``PATH = VALUE`` at the first ``=`` outside the path's keys.

    The keys are found as :func:`parse_path` reads them (:func:`scan_path`):
    a ``=`` inside a key, inside a ``{{ }}`` template or after a backslash
    belongs to the path, and so does a ``[`` inside an unquoted key value.
    Raises :class:`PathError` when the line has no such ``=``.
    """
    _, position = scan_path(line, stop_at_equals=True)
    if position < 0:
        raise PathError("a line has no '= value' after its path")
    path, value = line[:position].strip(), line[position + 1 :].strip()
    if not path:
        raise PathError("a line has a value but no path before '='")
    if not value:
        raise PathError(f"{path}: no value after '='")
    return path, value
