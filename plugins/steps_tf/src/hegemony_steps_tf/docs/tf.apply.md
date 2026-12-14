<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Apply OpenTofu or Terraform Changes

`tf.apply` applies exactly the plan a `tf.plan` step saved earlier in the
same run. The usual shape is plan, then an approval step, then apply.

## Using It

Pick the plan step in Plan step. Nothing about the configuration is
repeated: the apply runs in the plan step's working directory with the same
engine and image, so the lock file, providers, backend settings, and
variables are the ones that were planned. The image is run by the digest the
plan recorded, so a tag moved since the plan does not change the tool; when
the plan ran a copy from the platform registry, that copy is what the apply
pulls, and the plan's Cache image choice applies to the apply too. The apply
also checks the pulled image's ID against the one the plan recorded, and fails
before it starts the tool when they differ: the saved plan is applied only by
the image that made it. A plan that recorded an empty ID (it could not be
read) is refused, and so is an apply that cannot read the ID of the image it
pulled; the error says which, and a retry can pass. Only a plan from an older `tf.plan`, which
recorded no ID at all, is applied without this check. Give both steps shared (or
explicit) execution affinity so they share the run's workspace and worker; the
worker must have shared workspaces enabled. Every container step in the run
can write that workspace, so the apply copies the saved plan out of it and
applies the copy only when it has the SHA-256 digest the plan step recorded.

Provider credentials are never stored in a plan, so give them again in
Secret environment, as on the plan step. With OpenTofu state encryption, set
the same State encryption key the plan step used. With managed state, the
apply gets its own short-lived access to the state the plan step named.

When the plan has no changes, the step succeeds without starting a
container, whether or not either step has a shared workspace, and its
outputs are the ones the plan step read from the state, which nothing
changed since. If the run still holds the managed state for that plan, the
step ends the hold, but only one the plan step's lock took: a hold another
plan of the run took stays for that plan's apply. When the platform cannot
end the hold, or cannot tell which step took it, the hold may last until
the run ends, and the summary says so.

A provider API behind the organization's own CA needs Trust the
organization's CAs on this step too, as on the plan step; the apply fetches
no modules, so it has no Git login settings.

## Output

The apply's output streams into the step's live log and is kept as the
container output artifact. Later steps read the configuration's
non-sensitive outputs under `steps.NODE_ID.output.outputs`, for example
`steps.NODE_ID.output.outputs.vpc_id`; sensitive outputs are listed by name
in `steps.NODE_ID.output.sensitive_outputs` but their values are never kept.
`steps.NODE_ID.output.applied` is true when a plan was applied, and false
when the plan had no changes (the outputs are then the plan's).
`steps.NODE_ID.output.tool_version` is the version of OpenTofu or Terraform
that applied, such as `1.12.6`: the plan's version, since the apply runs the
plan's image (and the version the plan reported when nothing was applied).
It is empty when the tool reported none.

## When It Fails

The step fails before starting a container when Plan step names a step
that is not a `tf.plan` step or did not succeed in this run, and when the
plan has changes and a step lacks a shared workspace: the error says
whether the plan step ran without one (its saved plan is gone, so give it
shared affinity and plan again) or this step has none (shared affinity
missing, or the worker has shared workspaces disabled). It also fails when
the apply itself fails, and when the saved plan changed since the plan
step made it, so it is not the plan that was reviewed: plan again. It fails
before the tool starts when the pulled image's ID is not the one the plan
recorded (a copy in the platform registry was replaced, for example): the
error names both IDs. A plan
made by an older version of
`tf.plan`, which recorded no digest, is refused too: plan again. The tool refuses
a saved plan made stale by a state change since planning: plan again (a
`tf.plan` with Hold the state until apply keeps others from changing a
managed state meanwhile; this step's apply ends that hold, as does a plan
with no changes or one that fails). The
saved plan lives in the run's shared workspace; when that workspace is gone
(for example cleaned up after a worker restart while the run waited a long
time for approval), the step says so: plan again. The state lock is taken
for the apply; Lock timeout sets how long to wait for it, and when another
plan or apply holds it longer, the error names the holder from the lock's
Who and Info lines. A Timeout longer than the step's timeout raises the
step's timeout to fit it plus a minute. Managed state
access lasts as long as the step's timeout (its own Timeout, else the one
from its policy or the flow), plus a 10-minute margin, and at most 24
hours: the step's own Timeout is refused above 85800 seconds (whatever the
plan's state, since the plan step decides it), and a longer timeout from
the policy or the flow still ends the state access after 24 hours, which
the step's log says.

A cancelled step does not kill the apply: the tool receives SIGTERM, on
which it starts no new changes, lets those in progress finish, saves the
state and releases the lock, and it is killed only if it still runs after
Stop grace period (120 seconds by default). The same happens at the
timeout: the tool receives SIGTERM that long before the step's timeout (at
most half of it), so it can stop cleanly within the step's time. That
SIGTERM comes from inside the container (the image's `timeout` command,
with SIGKILL once the grace period has passed, and not before five
minutes), so an apply stops even when the worker
that should stop the container is gone, before the platform can free its
lock. A change the kill cuts off can be missing from the state; give
providers whose changes take long (a database instance) a longer grace
period. 0 stops the tool at once.

When the tool changes resources but cannot save the resulting state (the
backend is unreachable or refuses the write), it leaves the state in
`errored.tfstate`. The step saves it again (`state push`), retrying for
about 40 seconds. If that fails too, the step keeps the state as the run
artifact `errored.tfstate.gz` and says so: the working directory is deleted
when the run ends, so this is the only copy. It holds the state in clear,
secrets included, and anyone who can view the run can download it: save it
with `tofu state push` (or `terraform state push`), then delete the artifact,
before planning again. With OpenTofu state encryption the kept file is
encrypted too.

A failure to read the configuration's outputs after a successful apply does
not fail the step: the summary says the outputs could not be read.
