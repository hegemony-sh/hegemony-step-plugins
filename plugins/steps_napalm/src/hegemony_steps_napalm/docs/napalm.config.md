<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# NAPALM Config

`napalm.config` changes each target device's configuration with NAPALM's
candidate workflow: load the new configuration as a candidate, compare it
with the running one, then commit it or discard it. It works the same way on
Cisco IOS and IOS XE, Arista EOS and Cisco NX-OS.

## Using It

Targets come from the step's target picker; the session opens as for
`napalm.get`. Configuration is the text in the device's own syntax.
Templates are filled in before it is sent:

```text
interface Loopback100
 ip address {{ inputs.service_address }} 255.255.255.255
```

Mode picks how it is applied. Merge (the default) adds the lines to the
running configuration. Replace makes the text the whole configuration, so
anything it leaves out is removed: use it only with a complete
configuration.

For every device the step loads the candidate and records the difference.
When there is no difference, the candidate is discarded and nothing is
committed, so running the step twice changes nothing the second time.

Dry run only records the difference and discards the candidate. A common
flow is a dry run step, an approval step where a person reads the
difference, then the same step without Dry run.

Confirm Within (sec) makes the commit a confirmed commit. The device rolls
the change back by itself after that long unless it is confirmed. The step
confirms it only after a second, new session to the device succeeds. When
that session fails and the commit is still waiting for confirmation, the
step cancels it at once with the platform's own command (`configure session`
abort on EOS, `configure revert now` on IOS); if that fails too, the
device's own timer does. The same happens when the commit itself fails
(its reply timed out, say) but the device applied it and started its timer;
when the step cannot tell, it says so and leaves it to the timer. That
command only ever undoes the pending commit, so when the timer has already
fired, the device stays as the timer left it. The value is 0 (commit at once) or a multiple of 60 from 60 to
86340 (23 hours 59 minutes) on EOS, and to 7200 (2 hours) on IOS. A longer
value fails an IOS device before anything is loaded.

Before a confirmed commit, the step checks whether another confirmed change
is already waiting on the device, from another run or a person. If one is,
or the device cannot say, the device fails, its candidate is discarded and
nothing is committed: that change is left alone, to be confirmed, cancelled
or rolled back by its timer. Run the step again once it is settled. The
same holds when such a change starts between that check and the commit:
NAPALM refuses the commit before sending anything, and the step leaves the
other change alone. One rare case remains on IOS: if the device's answer
to that last check fails in another way (a timeout, say), the step treats
the commit as possibly applied and cancels the pending change, and on IOS
that cancel is device-wide. Avoid starting confirmed changes by hand on a
device while a flow commits to it.

What each platform needs:

- Cisco IOS and IOS XE: loading a candidate writes it to the device's flash
  through the same session, with the device's TCL shell (`tclsh`), so no SCP
  server is needed. Confirm Within needs the `archive` feature. A device
  without `file prompt quiet` gets it for the session only, and it is never
  saved to the startup configuration, unless the change itself sets it; one
  that has it keeps it.
- Arista EOS: uses configuration sessions; nothing extra is needed.
- Cisco NX-OS: Merge only. Replace would copy the file with SCP, outside
  the secured session, so the device fails with that reason. Confirm Within
  is not supported either.

On IOS and EOS, a line the device refuses fails the device and the candidate
is discarded, and a commit, confirmation or rollback the device refuses is
an error, not a success. On EOS, so is a difference the device refuses to
show: it fails the device rather than read as "no difference".

### One change per Cisco IOS device at a time

Run only one `napalm.config` or `napalm.rollback` on a Cisco IOS or IOS XE
device at a time, whether from one flow or several. Nothing stops two runs
from overlapping, so arrange it in the flows: target each IOS device from
one step at a time, and do not schedule flows that change the same IOS
devices to run at once.

The reason is that NAPALM's IOS driver keeps its working files under fixed
names on the device's flash: the candidate (`candidate_config.txt` for
Replace, `merge_config.txt` for Merge) and the copy it restores on rollback
(`rollback_config.txt`). Two sessions to the same device share them. If a
second run loads its candidate after the first compared its own, the first
commits the second's candidate, while its recorded difference still shows
its own. A second commit also overwrites the rollback copy, so a later
`napalm.rollback` returns to the state before the second commit, not the
first.

Arista EOS keeps each candidate in a configuration session of its own, so
overlapping runs cannot swap candidates there. They can still change the
same lines, and the last commit wins.

Max Parallel Devices defaults to 1, so devices change one after another.
Connect Timeout (sec), Command Timeout (sec) and Allow legacy SSH are
advanced.

## Output

The summary reads `napalm config <mode>: N/M devices ok, K changed` (or
`would change` for a dry run). K counts only changes that stayed: not one
rolled back, and not one a failed device leaves to its rollback timer, which
the summary counts as `left to the device's rollback timer`. Each device adds one `cli_output` evidence
record named `<device>:napalm diff` with its difference, or
`(no difference)`. Its command is `napalm diff`.

- `steps.NODE_ID.output.devices`: each device's result by name: `ok`,
  `error`, `driver`, `diff`, `changed`, `committed` and `confirmed`, and
  `rolled_back` when a confirmed commit was undone.
- `steps.NODE_ID.output.truncated`: differences cut short in the output, as
  `device.diff`; the evidence keeps all of each.

## Failure

A device fails when its session cannot open, NAPALM refuses the candidate
(a syntax error on the device), the commit fails, or the check after a
confirmed commit fails. A failed load or compare discards the candidate.
The step fails when any device fails.
