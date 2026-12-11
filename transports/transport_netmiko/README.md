<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-transport-netmiko

Netmiko network-CLI device transport for
[Hegemony](https://github.com/hegemony-sh/hegemony).

Registers the `netmiko` transport under the `hegemony.device_transports`
entry-point group — the concrete device-connection library behind the SDK
`Transport` I/O surface (`execute_command(s)`, `execute_command_timing`,
`scp_put`, `http_transfer`) for IOS-XE and other netmiko-supported platforms.

The transport is **not** named in handler ids: `netcli.*`, `shell.*`, and
other credentialed handlers reach it through `ctx.services.connect()`, and which
transport runs is resolved host-side from `device.access_config`. The host
resolves credentials into a `DeviceConnectionSpec` and injects its cancellation
registry, so this wheel never imports the platform's secret pipeline or settings.

## Host keys

When the host passes a `host_key_verifier` (hosts that check SSH host keys
do; the transport advertises `supports_host_key_verifier`), each hop, the
jump host first and then the device, accepts only the keys the verifier
trusts for it. A host that presents another key fails the connection during
the key exchange, before a password or private key is sent, and the
transport reports the key it saw to the verifier. On first contact the
transport fetches the host's key without logging in, has the verifier record
it, and then logs in accepting only that key. Without a verifier the
transport refuses to connect: it never connects without checking. Checks
switched off for a host (the verifier answers None) are the only way to
connect unchecked.

Netmiko takes host keys only from a file, so the device hop writes the
trusted keys to a private temporary `known_hosts` file and removes it once
the session is open.

SCP uploads (`scp_put`, used by `netcli.file_download`) run over a second
SSH connection that netmiko opens itself. It is held to the login's terms:
it accepts only the keys the login accepted, reaches the device through a
fresh channel of the same jump host with a connect timeout of its own, and
uses the same SSH algorithm policy. A changed key is reported to the verifier,
as at login.

The jump host and the SCP connection accept any of a host's trusted keys,
including two of one type (as during a key rotation). The device login itself
checks the first trusted key of each type: that is how netmiko reads its
known_hosts file.

## Agreed algorithms

When the host passes an `ssh_algorithm_recorder` (the transport advertises
`supports_ssh_algorithm_recorder`), each hop, the jump host first and then
the device, reports the key exchange, host key, cipher and MAC it agreed on
once it is logged in. paramiko drops both sides' KEXINIT messages after the
key exchange, so the transport connects through a paramiko transport that
keeps them (paramiko 3.2 or later), and the agreement is worked out from
them. paramiko 5.1.0 and later offer the post-quantum
`mlkem768x25519-sha256` key exchange first when `cryptography` supports
ML-KEM; an older paramiko records a classical one even when the device
offers more. A failure to record is logged and never fails the connection.

## SSH algorithm policy

Connections use the SDK's secure SSH policy by default. Both the device and
jump host follow that policy. The netcli steps expose an explicit
`allow_legacy_ssh` override; see the
[netcli security reference](https://github.com/hegemony-sh/hegemony-step-plugins/blob/main/plugins/steps_netcli/README.md#ssh-security)
for algorithms, key sizes, risks and library limitations.

Hosts constructing the transport directly can call
`configure_ssh_security(allow_legacy=True)` before any I/O. The setting belongs
to that transport instance and never changes library-wide defaults.

The connection spec can also allow legacy SSH for one hop:
`DeviceConnectionSpec.allow_legacy_ssh` for the device and
`JumpHostSpec.allow_legacy_ssh` for the jump host. Neither flag reaches the
other hop. Each recorded hop says whether the host key it presented is a weak
one (`SshAlgorithms.weak_host_key`).
