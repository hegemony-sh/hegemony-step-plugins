# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""``shell.file_download``'s Windows commands, run by a real PowerShell.

The handler tests check which commands a Windows host is sent; these run
them, against a local HTTP server, so a script PowerShell would refuse or
read differently fails here. They need PowerShell 7 (``pwsh``, on GitHub's
Ubuntu runners) or ``HEGEMONY_TEST_PWSH`` naming one, and are skipped
without it. Windows PowerShell 5.1 itself is covered only on a Windows host.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from hegemony_steps_shell.file_download import _WindowsHost

PWSH = os.environ.get("HEGEMONY_TEST_PWSH") or shutil.which("pwsh")
pytestmark = pytest.mark.skipif(not PWSH, reason="needs PowerShell (pwsh)")

BODY = bytes(range(256)) * 4099  # about 1 MiB, not a multiple of a buffer size


class _Server(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - the http.server name
        if self.path == "/dl/token/file.bin":
            self.send_response(200)
            self.send_header("Content-Length", str(len(BODY)))
            self.end_headers()
            self.wfile.write(BODY)
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/dl/token/file.bin")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - the base name
        """Keep the test output quiet."""


@pytest.fixture(scope="module")
def base_url() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """A directory whose name holds what PowerShell or cmd.exe could misread."""
    path = tmp_path / "O'Brien & [co] %TEMP% $x"
    path.mkdir()
    return path


def _run(command: str) -> subprocess.CompletedProcess[str]:
    words = command.split()
    assert words[0] == "powershell"
    assert PWSH
    return subprocess.run(
        [PWSH, *words[1:]], capture_output=True, text=True, timeout=120, check=False
    )


HOST = _WindowsHost()


def test_the_download_verify_and_move_steps_work(base_url: str, folder: Path) -> None:
    dest = folder / "file [1].bin"
    part = Path(f"{dest}.0a1b2c3d.part")

    missing = _run(HOST.is_directory(str(dest)))
    present = _run(HOST.is_directory(str(folder)))
    assert missing.returncode == 1
    assert present.returncode == 0
    fetched = _run(HOST.download(f"{base_url}/dl/token/file.bin", str(part), 60))
    assert fetched.returncode == 0, fetched.stderr
    assert part.read_bytes() == BODY
    summed = _run(HOST.sha256(str(part)))
    assert summed.stdout.split()[0] == hashlib.sha256(BODY).hexdigest()
    moved = _run(HOST.move(str(part), str(dest)))
    assert moved.returncode == 0, moved.stderr
    assert dest.read_bytes() == BODY and not part.exists()
    a_file = _run(HOST.is_file(str(dest)))
    a_directory = _run(HOST.is_file(str(folder)))
    assert a_file.returncode == 0
    assert a_directory.returncode == 1


def test_the_move_replaces_an_existing_file(folder: Path) -> None:
    dest = folder / "file.bin"
    dest.write_bytes(b"old")
    part = folder / "file.bin.1.part"
    part.write_bytes(b"new")

    moved = _run(HOST.move(str(part), str(dest)))

    assert moved.returncode == 0, moved.stderr
    assert dest.read_bytes() == b"new" and not part.exists()


def test_the_move_does_not_put_the_file_inside_a_directory(folder: Path) -> None:
    directory = folder / "file.bin"
    directory.mkdir()
    part = folder / "file.bin.1.part"
    part.write_bytes(b"new")

    moved = _run(HOST.move(str(part), str(directory)))

    assert moved.returncode == 1
    assert list(directory.iterdir()) == []


def test_the_download_does_not_write_into_an_existing_file(base_url: str, folder: Path) -> None:
    part = folder / "file.bin.1.part"
    part.write_bytes(b"someone else's")

    fetched = _run(HOST.download(f"{base_url}/dl/token/file.bin", str(part), 60))

    assert fetched.returncode == 1
    assert part.read_bytes() == b"someone else's"


@pytest.mark.parametrize(("path", "status"), [("/missing", "404"), ("/redirect", "302")])
def test_an_http_error_or_redirect_fails_with_a_one_line_message(
    base_url: str, folder: Path, path: str, status: str
) -> None:
    part = folder / "file.bin.1.part"

    fetched = _run(HOST.download(f"{base_url}{path}", str(part), 60))

    assert fetched.returncode == 1
    message = fetched.stderr.strip()
    assert status in message and "\n" not in message
    assert "CLIXML" not in message
    assert not part.exists() or part.stat().st_size == 0


def test_removing_the_staging_file_succeeds_whether_or_not_it_is_there(folder: Path) -> None:
    part = folder / "file.bin.1.part"
    part.write_bytes(b"x")

    removed = _run(HOST.remove(str(part)))
    assert removed.returncode == 0
    assert not part.exists()
    removed_again = _run(HOST.remove(str(part)))
    assert removed_again.returncode == 0


def test_a_missing_file_has_no_checksum(folder: Path) -> None:
    summed = _run(HOST.sha256(str(folder / "missing.bin")))

    assert summed.returncode == 1 and summed.stderr.strip()
