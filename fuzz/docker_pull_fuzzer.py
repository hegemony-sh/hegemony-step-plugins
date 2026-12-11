#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Feed the Engine API pull what the sandbox daemon streams back.

Raw seeds are the body of a ``POST /images/create`` response: JSON objects,
one per line. The pull may only fail with ``EnginePullError`` (its caller
then falls back to ``docker pull``). Every progress event it emits must stay
in range: a percentage between 0 and 100 that never goes back, no more bytes
or complete layers than in total; and its outcome names a ``sha256`` digest
or none.

Every input also builds the stream of a pull whose result is known: layers of
random sizes, some already present, whose statuses interleave in a random
order, sent in random pieces. The outcome must report the bytes fetched, the
daemon's digest and whether the image was up to date; an error object or a
stream without a closing status must fail the pull.
"""

import asyncio
import json
import re
import sys
from collections.abc import AsyncIterator

import atheris
import httpx

with atheris.instrument_imports(include=["hegemony_steps_container"]):
    from hegemony_steps_container.pull_progress import (
        BYTES_UNKNOWN,
        EnginePullError,
        PullOutcome,
        stream_pull,
    )

LOOP = asyncio.new_event_loop()
IMAGE = "registry.lab:5000/team/app:1.0"
#: No registry login is read from the machine running the fuzzer.
ENV = {"DOCKER_CONFIG": "/nonexistent/hegemony-fuzz"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def pull(pieces: list[bytes], clock_step: float) -> tuple[PullOutcome, list[dict[str, object]]]:
    events: list[dict[str, object]] = []
    ticks = [0.0]

    async def emit(message: str, *, attrs: dict[str, object]) -> None:
        assert IMAGE in message
        events.append(attrs)

    def now() -> float:
        ticks[0] += clock_step
        return ticks[0]

    async def body() -> AsyncIterator[bytes]:
        for piece in pieces:
            yield piece

    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=body()))
    outcome = LOOP.run_until_complete(
        stream_pull(
            image=IMAGE,
            docker_host="tcp://sandbox:2375",
            env=ENV,
            emit=emit,
            transport=transport,
            now=now,
        )
    )
    return outcome, events


def check_events(events: list[dict[str, object]]) -> None:
    last = 0.0
    for attrs in events:
        assert attrs["image"] == IMAGE
        assert attrs["phase"] in ("downloading", "extracting"), attrs
        current, complete, layers = (
            attrs["bytes_current"],
            attrs["layers_complete"],
            attrs["layers_total"],
        )
        assert isinstance(current, int) and isinstance(complete, int)
        assert isinstance(layers, int) and 0 <= complete <= layers, attrs
        total = attrs.get("bytes_total")
        assert 0 <= current <= (current if total is None else total), attrs
        if "progress_pct" in attrs:
            pct = attrs["progress_pct"]
            assert isinstance(pct, float) and last <= pct <= 100.0, (last, attrs)
            last = pct


def split(body: bytes, fdp: atheris.FuzzedDataProvider) -> list[bytes]:
    pieces = []
    while body:
        size = fdp.ConsumeIntInRange(1, max(1, len(body)))
        pieces.append(body[:size])
        body = body[size:]
    return pieces


def check_generated(fdp: atheris.FuzzedDataProvider) -> None:
    layers = []
    for index in range(fdp.ConsumeIntInRange(0, 4)):
        cached = fdp.ConsumeIntInRange(0, 3) == 0
        size = fdp.ConsumeIntInRange(1, 2**40)
        steps = sorted(fdp.ConsumeIntInRange(0, size) for _ in range(fdp.ConsumeIntInRange(0, 3)))
        layer_id = f"{index:012x}"
        if cached:
            statuses = [{"id": layer_id, "status": "Already exists"}]
        else:
            statuses = [{"id": layer_id, "status": "Pulling fs layer"}]
            statuses += [
                {
                    "id": layer_id,
                    "status": "Downloading",
                    "progressDetail": {"current": step, "total": size},
                }
                for step in steps
            ]
            statuses.append({"id": layer_id, "status": "Download complete"})
            statuses += [
                {
                    "id": layer_id,
                    "status": "Extracting",
                    "progressDetail": {"current": step, "total": size},
                }
                for step in steps
            ]
            statuses.append({"id": layer_id, "status": "Pull complete"})
        layers.append((cached, size if steps else 0, statuses))

    # Each layer's statuses in order, the layers interleaved at random.
    lines: list[dict[str, object]] = [{"id": "1.0", "status": "Pulling from team/app"}]
    queues = [statuses for _cached, _size, statuses in layers]
    while any(queues):
        waiting = [queue for queue in queues if queue]
        lines.append(waiting[fdp.ConsumeIntInRange(0, len(waiting) - 1)].pop(0))
    up_to_date = not any(not cached for cached, _size, _statuses in layers) and fdp.ConsumeBool()
    digest = "sha256:" + fdp.ConsumeBytes(32).hex().ljust(64, "0")
    failure = fdp.ConsumeIntInRange(0, 5)
    if failure == 0:
        lines.append({"error": "pull access denied", "errorDetail": {"message": "denied"}})
    if failure != 1:
        lines.append({"status": f"Digest: {digest}"})
        verdict = "Image is up to date" if up_to_date else "Downloaded newer image"
        lines.append({"status": f"Status: {verdict} for {IMAGE}"})
    body = b"".join(
        json.dumps(line).encode() + fdp.PickValueInList([b"\n", b"\r\n"]) for line in lines
    )

    clock_step = fdp.PickValueInList([0.0, 1.0, 3.0, 11.0])
    try:
        outcome, events = pull(split(body, fdp), clock_step)
    except EnginePullError:
        assert failure in (0, 1), lines
        return
    assert failure not in (0, 1), lines
    check_events(events)
    # A layer that never reported its size (0 here) leaves the total unknown.
    fetched = [size for cached, size, _statuses in layers if not cached]
    assert outcome.up_to_date == up_to_date
    assert outcome.digest == digest
    measured = up_to_date or (fetched and all(fetched))
    expected = sum(fetched) if measured else BYTES_UNKNOWN
    assert outcome.bytes_downloaded == expected, (outcome, layers)


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    check_generated(fdp)

    try:
        outcome, events = pull([data[:16384]], 3.0)
    except EnginePullError:
        return
    check_events(events)
    assert outcome.bytes_downloaded == BYTES_UNKNOWN or outcome.bytes_downloaded >= 0
    assert outcome.digest == "" or DIGEST.fullmatch(outcome.digest), outcome


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
