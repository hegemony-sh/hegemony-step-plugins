<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# gNMI Confirm Commit

`gnmi.commit` confirms the confirmed commit an earlier `gnmi.set` step left
pending, so the change stays. Put it after the checks (or the approval) that
follow a `gnmi.set` step whose Commit is "Confirm in a later step".

## Using It

Change Step chooses that `gnmi.set` step. Its output names each device's
pending commit by a commit id; for each target device this step opens a new
gNMI connection and sends a Set that carries only the commit confirmed
extension's confirm for that id. Target the same devices as the change step.

Each device is matched to its result by the `device_id` the change step
recorded; a result recorded for another device (or a name several target
devices share without ids) fails that device before any connection opens. A
device whose confirmed commit got no answer (`commit_uncertain`) is settled
too. Port (a device's own `access_config.gnmi.port` first), Login, TLS,
timeouts and Max Parallel Devices (default 10) work as in `gnmi.get`.

The confirmation must arrive before the change step's Confirm Timeout runs
out; after that the device has already restored the previous configuration.

## Output

The summary reads `gnmi commit: N/M devices`.

- `steps.NODE_ID.output.devices`: each device's result by name: `ok`,
  `error`, `commit_id`, `skipped` and `confirmed`.
- `steps.NODE_ID.output.truncated`: always empty for this step.

## When It Fails

The step fails when Change Step is not set or has no output in this run. A
device the change step committed at once (or only read, in a dry run) has
nothing pending and is skipped, with `skipped` true. A device fails when the
change step has no result for it or failed on it, when several target
devices share its name without ids that tell their results apart, when it
cannot be reached or refuses the login, and when it refuses the commit id:
the commit was confirmed or cancelled already, or rolled back when its
rollback duration ran out. When the device's answer is lost, the error says
the confirmation may have reached it; check its configuration before running the
step again.
