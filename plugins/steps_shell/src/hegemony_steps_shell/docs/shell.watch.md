<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Watch Shell Output

`shell.watch` runs one long command, such as `tail -F /var/log/syslog` or
`journalctl -f -u nginx`, on every target host at the same time, and follows
its output for a set time. Use it to watch a host's logs while a change runs
in a parallel branch of the flow: put it next to the change, before the join,
with a Duration that covers the change.

## Using It

Command is the command to follow; it runs in `sh -c` or `bash -c`, as
Interpreter says (sh by default), so a pipeline works. A program in a
pipeline that buffers its output when it does not write to a terminal, such
as `grep`, needs its own option to write each line at once
(`grep --line-buffered`), or its lines arrive only at the end. Command
accepts `{{ }}` values under the rules of `shell.execute`: every value ends
with `| quote` and stands outside quotes.

Duration (sec), 300 by default, is how long the step watches. The step runs
the command under the host's `timeout` tool (GNU coreutils, or BusyBox 1.35
or later), which stops it on the host when Duration is up: first with a TERM
signal, then with KILL 5 seconds later. A host without `timeout` fails with
exit 127 (the Logs tab shows `timeout: not found`); an older BusyBox, whose
`timeout` lacks the `-k` option, fails with its usage message in the Logs
tab. The step's timeout is raised to cover
Duration. On a platform that does not raise it, the step watches only for
the time its timeout leaves, and says so in its metrics.

The output streams into the run's Logs tab as it arrives, per host. All
selected hosts are watched together, so a step takes at most 32 hosts.
Connect Timeout (sec) bounds each login (10 s by default). Allow legacy SSH
works as in `shell.execute`.

A host whose connection is lost before Duration is up, such as one that
reboots, fails by default. With **Reconnect when the connection is lost**
on, the step waits Reconnect Interval (sec) (15 by default), logs in again
and runs the command again, under `timeout` for the rest of Duration. It
keeps trying at that interval while the host is not reachable. The host then
passes, as long as it is back before Duration is up and the patterns pass.
A command that ends without an exit status counts as a lost connection
then. The checks span every connection: a Fail Pattern line printed before
the reboot still fails the host, and an Expect Pattern line printed after it
counts. What the host prints while it is away is not seen, and a command
that starts by printing old lines, such as `tail -F` with its last ten, prints
them again (use `tail -n 0 -F` to start at the end). A login the host or
the platform refuses (a wrong password, a host key that changed, missing
credentials) stops the retries at once and fails the host.

Optional patterns check the output. Each is a regular expression (Python
syntax) searched for in each line of the command's standard output and
standard error; start it with `(?i)` to ignore case.

- **Fail Pattern**: a host fails when any line matches, such as
  `(?i)error|out of memory`.
- **Expect Pattern**: a host fails unless at least one line matches, such as
  `Started nginx`.
- **Stop Pattern**: the host's watch ends as soon as a line matches, such as
  `Started nginx` when the change is over once the service is up. Ending
  this way is not a failure; Fail Pattern and Expect Pattern still apply to
  the lines read until then.

On a platform whose shell connection hands over output as it arrives
(`supports_exec_stream`), the step checks each line at once: Stop Pattern
ends the watch then, and so does a Fail Pattern line when **Stop at the
first Fail Pattern match** is on. By default a host is watched until
Duration is up, so its evidence holds everything it printed. The step then
ends the command and stops reading; the command's exit code says nothing
in that case. On an older platform the output comes back only when the
command ends, so the step checks Fail Pattern and Expect Pattern then,
and Stop Pattern and Stop at the first Fail Pattern match have no effect.
A last line without a line break is checked only once the command is
over; a Stop Pattern match there does not count as an early stop, so the
command's exit code still decides. Output without a line break is checked
in pieces of 100,000 characters, so a pattern that spans such a cut is
not seen.

## Output

The summary names the command, the host count, the duration and how many
hosts a Stop Pattern line ended. Each host adds one `cli_output` evidence
record, named after the command (with the host's name when several hosts
are watched). It holds each line the command printed, after the time it
arrived (UTC, ISO 8601 with milliseconds, such as
`2026-11-28T10:00:01.123Z  Nov 28 10:00:01 web1 nginx: started`), with
standard error lines marked `[stderr]`, so the records of several hosts
line up in time. Without streaming every line carries the time the output
came back. A reconnect shows among them as two lines of the step's own,
`-- the connection was lost; reconnecting` and `-- reconnected (reconnect 1)`,
which the patterns do not read. It keeps the last million characters of these lines when there
are more. Its data records the time the watch started (`started_at`),
whether the output was streamed (`streamed`), the exit code, the reconnects,
how the watch
ended, the pattern results named below and the end of the standard error.

- `steps.NODE_ID.output.passed`: true when every host watched to the end
  (or to a Stop Pattern line, or the command ended by itself with exit
  code 0) and passed the patterns.
- `steps.NODE_ID.output.devices`: each host's result by name (`name (id)`
  when two hosts share a name): `ended`
  (`duration` when Duration was up, `stop_pattern` when a line matched Stop
  Pattern, `fail_pattern` when a Fail Pattern line ended it, `exited` when
  the command ended by itself with exit code 0, `failed` when it ended with
  another exit code or the host could not be watched, `disconnected` when
  the connection was lost and the host was not back in time), `exit_code`,
  `reconnects` (how many times the step logged in again),
  `disconnected_seconds` (the time the host was away), `lines` (lines printed that are not
  blank), `fail_matches` (the first 20 lines that matched Fail Pattern),
  `expect_matched` (true or false, or null without Expect Pattern),
  `expect_match` (the first line that matched Expect Pattern), `stop_match`
  (the line that matched Stop Pattern) and `error`. Each matched line is
  given as `at` (the UTC time it arrived) and `line` (cut at 500
  characters). The error counts every line that matched Fail Pattern.
- `steps.NODE_ID.output.stdout`: the last 4096 characters of the combined
  standard output of every host.

Metrics record `device_count`, `duration_seconds` (the time watched) and
`elapsed_seconds`.

## When It Fails

The step fails without connecting when no targets are selected, when more
than 32 hosts are selected, when Command is empty, or when a pattern is not
a valid regular expression. A host fails when it has no management address,
when the login fails, when the connection is lost during the watch and
Reconnect is off or the host is not back in time, when it refuses a new
login, when the
command ends with an exit code other than 0 before Duration is up (such as a
file that `tail` cannot read), when a line matches Fail Pattern, and when no
line matches Expect Pattern. One failing host fails the step; the others'
results and evidence are kept. A host whose connection is lost, or whose
command does not stop in time, keeps the lines checked until then in its
result and evidence.

The step's error names the exit code (`exit 1`) or what went wrong (`could
not open a shell connection (ConnectionRefusedError)`), never text the host
printed: the platform removes resolved secrets from the run's Logs tab but
not from the error. The host's own message, such as `tail: cannot open
'/var/log/nope'` or `sh: timeout: not found`, is in the Logs tab.

`timeout` reports the end of Duration as exit code 124 (GNU coreutils), or
143 or 137 (BusyBox). The step reads each of these as the end of the watch,
so a command that ends by itself with one of them also counts as watched to
the end.
