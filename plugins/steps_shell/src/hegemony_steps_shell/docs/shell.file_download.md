<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Download File to Host

`shell.file_download` has each target Linux/Unix or Windows host download one
file from a file repository by itself, over HTTP or HTTPS: a release archive,
a package, a configuration bundle. A Linux/Unix host uses `curl`; a Windows
host (a device reached over WinRM) uses Windows PowerShell. The file does not pass through
the worker. For a network device, use `netcli.file_download` (Download File
to Device) instead.

## Using It

Pick the file with **File**; the step takes exactly one. Browse the file
repositories and pick it, or type a template that gives a file reference: a
run-form field of the "Repository file" type (`{{ inputs.package }}`), or
another download step's `{{ steps.NODE_ID.output.file }}`. A reference
names the file by its repository's name and its path there
(`{"repository": "Internal object storage", "path": "releases/app-release-1.4.2.tar.gz"}`).
The repository is looked up in the run's organization first, then in the
shared organization. Two files with the same path in one repository are
refused as ambiguous: remove or move one. A file the field names directly
cannot be deleted from the repository while the flow uses it.

**File by id (legacy)**, under the advanced settings, is how flows saved
before **File** name the file: by its stored id. Such flows keep working.
Set one of the two, not both. Naming a file by repository and path needs a
Hegemony version that supports it; an older one fails the step and says to
upgrade or use a file id.

**Destination Directory** is the directory the file goes into, as an absolute
path (`/var/tmp` by default). On a Windows host it is a Windows path, with a
drive (`C:\Windows\Temp`) or a share (`\\fileserver\drop`); the default
`/var/tmp` is refused there, so set one. It must exist, and the account the step logs in
with must be able to write to it; the step does not create it and does not use
`sudo`. **Destination Filename** names the file there; left empty, the file
keeps the name it has in the repository. It is a file name only, with no
slash. Neither field may contain a line break or another control character.
Targets are chosen with the role-based target picker.

For each host, the step connects over the device's remote-shell transport
(SSH, or WinRM for a device with WinRM access, resolved from the device's
access configuration as `shell.execute` does), asks the platform for a
download link, and runs on a Linux/Unix host:

1. `test -d <destination>`: a directory of that name is refused, before
   anything is downloaded.
2. `curl -fsS --max-time <timeout> -o <destination>.<random>.part <link>`
3. `sha256sum < <destination>.<random>.part`, when **Verify checksum** is on
   (the default): the result must equal the stored file's SHA-256.
4. `mv -f <destination>.<random>.part <destination>`
5. `test -f <destination>`: the file must be there as a regular file.

So the file appears under its name only once it is complete and, with the
check on, verified. A download that fails or does not match leaves nothing
behind: the `.part` file is removed, as far as the host still answers. Every
transfer has a `.part` file of its own, so two runs staging the same file on
one host do not disturb each other; the one that finishes last provides the
file. An existing file of that name is replaced. The host needs `curl`, and
`sha256sum` for the check; turn **Verify checksum** off on a host without it.

### On a Windows host

The same five steps run as Windows PowerShell commands, each passed as
`powershell -EncodedCommand`, so cmd.exe never reads a path or the link as
its own syntax:

1. `Test-Path -PathType Container` refuses a directory of that name.
2. .NET's `HttpWebRequest` streams the link into a new
   `<destination>.<random>.part` file. It does not follow a redirect, and an
   HTTP error fails the download, as `curl -f` does.
3. `Get-FileHash -Algorithm SHA256`, when **Verify checksum** is on. It needs
   PowerShell 4 or later (Windows Server 2012 R2 and newer have it).
4. `[IO.File]::Replace` or `[IO.File]::Move` puts the file in place. Neither
   moves it into a directory of that name.
5. `Test-Path -PathType Leaf`: the file must be there as a regular file.

A file name Windows does not allow (with `< > : " / \ | ? *`, ending in a
dot or a space, or a device name such as `NUL` or `con.txt`) is refused; set **Destination Filename** for such a stored
file. The host checks the platform's certificate against its own Windows
certificate store, and uses the system's proxy settings.

Two limits follow from doing this with plain commands on the host:

- Use a destination directory that accounts you do not trust cannot write
  to. An account that can replace files in the directory could swap the
  download before it is moved into place, as it could swap the finished file
  afterwards; the checksum check cannot rule that out. A shared directory
  with the sticky bit (as `/tmp` and `/var/tmp` have, the default included)
  stops other accounts from renaming or deleting the file, which is weaker:
  it does not stop them from writing to a file whose permissions allow it.
  For a file that matters, name a directory only the login account can write
  to.
- A run that is cancelled while a host downloads can leave that host's
  `<destination>.<random>.part` file behind. It is safe to delete.

The link looks like `<platform address>/dl/<token>/<filename>`. The token in
it opens that one file and nothing else. Each host gets a link of its own,
issued right before its download and ended right after it; an unused link
expires after ten minutes. While the download runs, the link is visible in the
host's process list to other accounts on that host (on Windows inside the
encoded command, which is base64 text anyone there can decode). The platform records each
issued link in the audit log, with the run, the step and the file.

Hosts must be able to reach the platform at the address an administrator set
as `HEGEMONY_API_EXTERNAL_URL`. They do not need to reach the object store.
With an `https://` address the host must trust the platform's certificate.

**Transfer timeout** (one hour by default, at most 24 hours) limits one
host's download. The step's own timeout (two hours unless set) still covers
the whole step, so it must leave time for every host. **Max Parallel
Devices** controls the fan-out: 1 (the default) handles hosts one after
another, higher values up to that many at once (capped at 32).

## SSH Compatibility

Allow legacy SSH algorithms defaults to off. Enable `allow_legacy_ssh` only
for older hosts which require weak algorithms or small host keys; it applies
to the host and jump host for this step. Host-key verification still applies,
and a failed secure connection never retries weakly. Prefer upgrading the
host; use legacy mode only on a trusted network. The setting needs a Hegemony
version that supports it for shell steps; an older one refuses the step rather
than connecting securely in its place.

## Output

Later steps can read:

- `steps.NODE_ID.output.filename` and `steps.NODE_ID.output.file_id`: the
  stored file.
- `steps.NODE_ID.output.dest_dir`, `steps.NODE_ID.output.dest_filename` and
  `steps.NODE_ID.output.dest_path`: where it went (`dest_path` is the two
  joined).
- `steps.NODE_ID.output.size_bytes`, `steps.NODE_ID.output.sha256` and
  `steps.NODE_ID.output.md5`: the stored file's size and checksums. `md5` is
  null for a file stored without one.
- `steps.NODE_ID.output.verified`: whether every host's copy passed the
  checksum check.
- `steps.NODE_ID.output.transferred_count`: how many hosts completed the
  download.
- `steps.NODE_ID.output.repository`, `steps.NODE_ID.output.path` and
  `steps.NODE_ID.output.folder`: the file repository's name, the file's path in
  it (folder and file name) and its folder (empty for the repository root).
  `steps.NODE_ID.output.repository_id` is the repository's id.
- `steps.NODE_ID.output.content_type` and `steps.NODE_ID.output.sha512`: the
  stored file's content type and SHA-512 (null for a file stored without one).
- `steps.NODE_ID.output.tags` and `steps.NODE_ID.output.attributes`: the
  file's `key=value` tags and its attributes, as the file repository holds
  them (for example `{{ steps.NODE_ID.output.tags.stage }}`).
  `steps.NODE_ID.output.metadata` is the attributes under their older name.
- `steps.NODE_ID.output.file`: a file reference to the same file
  (`{"repository": ..., "path": ...}`). Another download step takes it as
  its **File**: `{{ steps.NODE_ID.output.file }}`. The next step looks the
  repository and path up again, so it gets whatever file is at that path
  then. To get exactly the file this step downloaded, pass
  `{{ steps.NODE_ID.output.file_id }}` as its **File by id (legacy)**
  instead. `file` is null when the platform did not report where the file
  is (an older platform given a file id); pass the id then too.

The repository keys need a Hegemony version that reports them; an older one
leaves them null when the step names the file by id.

Each host contributes a "File download" evidence artifact with the file's
details (repository, path and checksums included) and where it went. A host that fails contributes an "Error" artifact
instead; the download link never appears in either. Metrics record
`device_count`, `transferred_count` and `size_bytes`.

## When It Fails

The step fails immediately when no target devices are configured, when no
file or more than one is selected, when both File and File by id (legacy) are
set, when File is not a file reference, when Destination Directory is not an
absolute path (POSIX or Windows), when Destination Directory or Destination Filename contains a
line break or another control character, when Destination Filename has a
directory part, and on a platform that cannot issue download links. Per host,
it fails when the device has no management host, when the connection fails,
when Destination Directory is a POSIX path and the host runs Windows, or the
other way round, when a file name is one Windows does not allow on a Windows
host,
when the file is not one the run's organization may read or its path is
ambiguous, when the platform cannot open files by repository and path, when the stored
file's name contains a control character or a directory part and no
Destination Filename is set, when the platform has no
`HEGEMONY_API_EXTERNAL_URL`, when the download fails (`curl` is not installed, the host
cannot reach the platform, the directory does not exist or is not writable,
the disk is full, the transfer timed out), when the destination is a
directory, when the checksum cannot be
computed or does not match, when the file cannot be moved into place, and
when the destination is not a regular file after the move. One
failing host does not stop the others, but all must succeed for the step to
succeed.
