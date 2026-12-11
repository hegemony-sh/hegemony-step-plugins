<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Watch CLI Output

`netcli.watch` logs in to every target device at the same time, sends a few
setup commands, and then reads what the devices print on that session for a
set time. With the default setup command, `terminal monitor`, a Cisco device
sends its log messages to the session, so the step records what the devices
log while a change runs. Put it in a parallel branch next to the change,
before the join, with a Duration that covers the change.

## Using It

Setup Commands are exec-mode commands sent one by one before the watch
starts, on the same session, at most 10; `terminal monitor` by default. Each
one waits for the prompt, as in `netcli.execute`, within Command Timeout
(sec) (30 by default). When one fails (the device prints an error such as
`% Invalid input`, or it does not answer in time) the device is not watched
and fails. For a device that needs another command to send its log messages
to the session, write that command instead. A device that only prints, such
as one showing a debug, can have no setup commands at all.

Duration (sec), 300 by default, is how long the step reads after the setup
commands. The step's timeout is raised to cover it. On a platform that does
not raise it, the step watches only for the time its timeout leaves, and its
metrics show the time it watched.

A device's line `exec-timeout` (10 minutes by default on Cisco IOS) counts
the time since the device last received input, so it would end a long watch.
Keepalive (sec), 300 by default, sends an empty line that often, which makes
the device print its prompt into the output. Set it to 0 to send nothing.

A device that closes the session before Duration is up, such as one that
reloads, fails by default. With **Reconnect when the device closes the
session** on, the step waits Reconnect Interval (sec) (15 by default), logs
in again, sends the setup commands again and watches for the rest of
Duration. It keeps trying at that interval while the device is not
reachable. The device then passes, as long as it is back before Duration is
up and the patterns pass. The checks span every session: a Fail Pattern
line printed before the reload still fails the device, and an Expect Pattern
line printed after it counts. What the device prints while it is away is
not seen. A login the device or the platform refuses (a wrong password, a
host key that changed, missing credentials) stops the retries at once,
rather than trying a wrong password again and again, and fails the device.

All selected devices are watched together, so a step takes at most 32
devices. Connect Timeout (sec) bounds each login (10 s by default). Allow
legacy SSH works as in `netcli.execute`.

Two optional patterns check the output. Each is a regular expression (Python
syntax) searched for in each line the device printed after the login: the
setup commands' output, where a log message that arrives while a command
runs lands, and everything printed during the watch. Start it with `(?i)` to
ignore case.

- **Fail Pattern**: a device fails when any line matches, such as
  `%LINK-3-UPDOWN` or `%OSPF-5-ADJCHG.*Down`.
- **Expect Pattern**: a device fails unless at least one line matches, such
  as `%BGP-5-ADJCHANGE.*Up`.
- **Stop Pattern**: the device's watch ends as soon as a line matches, such
  as `%BGP-5-ADJCHANGE.*Up` when the change is over once a neighbor is back.
  Ending this way is not a failure; Fail Pattern and Expect Pattern still
  apply to the lines read until then.

The step checks each line of the watch as it arrives, so Stop Pattern ends
the watch at once. With **Stop at the first Fail Pattern match** on, a Fail
Pattern line ends the device's watch at once too; by default the device is
watched until Duration is up, so its evidence holds everything it printed.
Output without a line break is checked in pieces of 100,000 characters, so
a pattern that spans such a cut is not seen. A Stop Pattern line that is
checked only after the watch, because it had no line break, does not count
as an early stop. The setup commands' output comes back only when the watch ends, so it is
checked then, against Fail Pattern and Expect Pattern; it cannot stop the
watch.

The step needs a device transport that can follow output: the netmiko
(default) and scrapli transports can. A device on another transport, such as
AsyncSSH, fails with a message naming the transports that work. The output
streams into the run's Logs tab as it arrives, per device, after the setup
commands' transcript.

## Output

The summary names the device count, the duration and how many devices a Stop
Pattern line ended. Each device adds one
`cli_output` evidence record named "Watch" (with the device's name when
several devices are watched). It holds the setup commands' transcript and
then each line the device printed during the watch, after the time it
arrived (UTC, ISO 8601 with milliseconds, such as
`2026-11-28T10:00:01.123Z  %LINK-3-UPDOWN: ...`), so the records of several
devices line up in time. A reconnect shows among them as two lines of the
step's own, `-- the device closed the session; reconnecting` and
`-- reconnected (reconnect 1)`, which the patterns do not read. It keeps the last million characters of these
lines when there are more. Its data records the commands, the time the watch
started (`started_at`), the time watched, how the watch ended and the
pattern results named below.

- `steps.NODE_ID.output.passed`: true when every device was watched to the
  end (or to a Stop Pattern line) and passed the patterns.
- `steps.NODE_ID.output.devices`: each device's result by name (`name (id)`
  when two devices share a name): `ended`
  (`duration` when Duration was up, `stop_pattern` when a line matched Stop
  Pattern, `fail_pattern` when a Fail Pattern line ended it,
  `disconnected` when the device closed the session first, `cancelled`
  when the run was cancelled, `failed` when the device had no address, the login or a setup command
  failed, or its transport cannot follow output), `elapsed_seconds` (the time watched, over every session),
  `reconnects` (how many times the step logged in again),
  `disconnected_seconds` (the time the device was away), `lines` (lines checked
  that are not blank), `fail_matches` (the first 20 lines that matched Fail
  Pattern), `expect_matched` (true or false, or null without Expect
  Pattern), `expect_match` (the first line that matched Expect Pattern),
  `stop_match` (the line that matched Stop Pattern) and `error`. Each
  matched line is given as `at` (the UTC time it arrived) and `line` (cut
  at 500 characters); lines from the setup commands carry the time the
  watch started. The error counts every line that matched Fail Pattern.
- `steps.NODE_ID.output.stdout`: the last 4096 characters of the combined
  output of every device.

Metrics record `device_count`, `duration_seconds` (the time watched) and
`elapsed_seconds`.

## When It Fails

The step fails without connecting when no targets are selected, when more
than 32 devices are selected, when more than 10 setup commands are given,
or when a pattern is not a valid regular expression. A device fails when it
has no management address, when its transport cannot follow output, when
the login fails, when a setup command fails, when the device closes the
session before Duration is up (it reloads) and Reconnect is off or it is
not back in time, when it refuses a new login, when the run is cancelled, when
a line matches Fail Pattern, and when no line matches Expect Pattern. One
failing device fails the step; the others' results and evidence are kept.
