# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""ansible.playbook: generated inventory, credentials, run script, results."""

from __future__ import annotations

import json
import os
import shlex
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import pytest

from hegemony_step_sdk import (
    ContainerRuntime,
    DeviceCredentials,
    HandlerContext,
    HandlerServices,
    JumpHostSpec,
)
from hegemony_step_sdk.docs import load_docs_bundle
from hegemony_steps_ansible.inventory import (
    build_inventory,
    group_name,
    has_template,
    is_plain_host,
    literal,
    platform_connection,
)
from hegemony_steps_ansible.playbook import (
    CALLBACK_DIR,
    DEFAULT_IMAGE,
    EXTRA_VARS_FILE,
    INVENTORY_FILE,
    KEYS_DIR,
    MAX_ERROR_MESSAGE_CHARS,
    MAX_OUTPUT_BYTES,
    MAX_OUTPUT_HOST_NAMES,
    RUN_SCRIPT,
    SECRETS_FILE,
    AnsiblePlaybookConfig,
    AnsiblePlaybookHandler,
    _ansible_env,
    _bounded_output,
    _failure_detail,
    build_run_script,
    credential_host_vars,
    execution_image,
)
from hegemony_steps_ansible.results import (
    CALLBACK_NAME,
    CALLBACK_SOURCE,
    MAX_DIFF_CHARS,
    MAX_MESSAGE_CHARS,
    MAX_RESULTS_BYTES,
    MAX_TASK_RECORDS,
    RESULTS_FILE,
    VERSION_FILE,
    parse_results,
    parse_version,
    render_host_report,
)
from hegemony_steps_container.pull_progress import EnginePullUnsupported
from hegemony_steps_container.runner import MAX_COLLECTED_BYTES
from hegemony_steps_container.streams import strip_ansi


def _device(name: str, **extra: Any) -> dict[str, Any]:
    device: dict[str, Any] = {
        "id": f"id-{name}",
        "name": name,
        "mgmt_host": f"10.0.0.{len(name)}",
        "mgmt_port": 22,
        "platform": "ios-xe",
        "provider_id": "netbox:main",
        "tags": {"env": "prod"},
        "attributes": {},
        "site": {"id": "s1", "name": "ams01", "path": "emea/nl/ams01"},
        "access_config": {"ssh": {"username_ref": "admin", "password_ref": "x"}},
    }
    device.update(extra)
    return device


# ── template safety ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value",
    [
        "plain",
        "pa{{ss",
        "{{ lookup('pipe', 'cat /hegemony/ansible/secrets.json') }}",
        "x{%- if true %}y{% endif %}z",
        "{# comment #}",
        "{{{",
        "}}",
        "a{'b'}c",
        # Ansible reads a leading '#jinja2:' line as delimiter overrides, so
        # the rest would run with [[ ]] as the expression markers.
        "#jinja2:variable_start_string:'[[', variable_end_string:']]'\n[[ lookup('pipe', 'id') ]]",
        "#jinja2:",
        # Only a header at the very start is read as one.
        "note: #jinja2:variable_start_string:'[['",
    ],
)
def test_literal_renders_back_to_the_same_text_and_runs_nothing(value):
    """Ansible templates what it reads from inventory and -e files: an escaped value
    renders as written, so a password with braces works and an injected expression
    is plain text."""
    import jinja2

    escaped = literal(value)
    assert jinja2.Environment().from_string(escaped).render() == value
    assert literal({"k": [value]}) == {"k": [escaped]}
    assert has_template(value) == (escaped != value)


def test_device_records_never_reach_ansible_as_templates():
    injected = "{{ lookup('pipe', 'id') }}"
    device = _device(
        "r1",
        mgmt_host=injected,
        attributes={
            "note": injected,
            "ansible_vars": {"ntp_server": injected, "ansible_network_os": "cisco.ios.ios"},
        },
    )
    [host] = build_inventory({"routers": [device]}).hosts

    assert host.variables["ansible_host"] == literal(injected)
    assert host.variables["hegemony"]["attributes"]["note"] == literal(injected)
    # A template in an ansible_vars value is not applied at all.
    assert "ntp_server" not in host.variables
    assert host.ignored_vars == ["ntp_server"]
    assert host.variables["ansible_network_os"] == "cisco.ios.ios"


# ── inventory ────────────────────────────────────────────────────────────────


def test_inventory_groups_hosts_by_role_platform_site_tag_provider():
    r1 = _device("r1")
    srv = _device("srv-01", platform="linux", tags={}, site=None, provider_id="local")
    inventory = build_inventory({"core-routers": [r1], "servers": [srv]})
    document = inventory.document()

    hosts = document["all"]["hosts"]
    assert hosts["r1"]["ansible_host"] == r1["mgmt_host"]
    assert hosts["r1"]["ansible_connection"] == "ansible.netcommon.network_cli"
    assert hosts["r1"]["ansible_network_os"] == "cisco.ios.ios"
    assert hosts["r1"]["ansible_network_cli_ssh_type"] == "libssh"
    assert hosts["srv-01"]["ansible_connection"] == "ssh"
    assert "ansible_network_os" not in hosts["srv-01"]
    assert hosts["r1"]["hegemony"]["site"] == "emea/nl/ams01"
    assert "access_config" not in json.dumps(document)

    groups = document["all"]["children"]
    assert set(groups["core_routers"]["hosts"]) == {"r1"}
    assert set(groups["servers"]["hosts"]) == {"srv-01"}
    assert set(groups["platform_ios_xe"]["hosts"]) == {"r1"}
    assert set(groups["platform_linux"]["hosts"]) == {"srv-01"}
    assert set(groups["tag_env_prod"]["hosts"]) == {"r1"}
    assert set(groups["provider_netbox_main"]["hosts"]) == {"r1"}
    # Site hierarchy nests, and only the root is top level.
    assert "site_emea_nl" not in groups
    nl = groups["site_emea"]["children"]["site_emea_nl"]
    assert set(nl["children"]["site_emea_nl_ams01"]["hosts"]) == {"r1"}


def test_inventory_lists_a_device_in_two_roles_once():
    r1 = _device("r1")
    inventory = build_inventory({"a": [r1], "b": [dict(r1)]})
    assert [host.name for host in inventory.hosts] == ["r1"]
    assert {"a", "b"} <= inventory.hosts[0].groups


def test_inventory_host_names_are_file_safe_and_unique():
    inventory = build_inventory(
        {
            "r": [
                _device("../etc/passwd", id="a"),
                _device("core 1:22", id="b"),
                _device("core 1:22", id="c"),
            ]
        },
        group_by=[],
    )
    names = [host.name for host in inventory.hosts]
    assert names == ["_etc_passwd", "core_1_22", "core_1_22__2"]


@pytest.mark.parametrize(
    ("role", "message"),
    [
        ("all", "which Ansible reserves"),
        ("Ungrouped", "which Ansible reserves"),
        ("site-emea", "which the site groups use"),
        ("platform_linux", "which the platform groups use"),
        ("tag_env_prod", "which the tag groups use"),
        ("provider", "which the provider groups use"),
    ],
)
def test_role_groups_that_would_merge_with_other_groups_are_refused(role, message):
    with pytest.raises(ValueError, match=message):
        build_inventory({role: [_device("r1")]})


def test_a_prefixed_role_is_fine_when_that_dimension_is_off():
    inventory = build_inventory({"site_emea": [_device("r1")]}, group_by=["role", "tag"])
    assert "site_emea" in inventory.document()["all"]["children"]


@pytest.mark.asyncio
async def test_a_reserved_role_group_fails_before_docker(monkeypatch):
    state = _install_docker(monkeypatch, collected=None, exit_code=0)
    ctx = _ctx({"playbook": "site.yml"}, [])
    ctx.target_devices_by_role = {"all": [_device("r1")]}
    ctx.target_roles = ["all"]
    result = await AnsiblePlaybookHandler().execute(ctx)
    assert result.success is False
    assert "role 'all' would be the inventory group 'all'" in (result.error or "")
    assert state["calls"] == []


def test_inventory_group_by_limits_derived_groups():
    inventory = build_inventory({"routers": [_device("r1")]}, group_by=["role"])
    assert set(inventory.document()["all"]["children"]) == {"routers"}


def test_device_ansible_vars_attribute_tunes_host_variables():
    device = _device(
        "fw1",
        platform="fortios",
        attributes={
            "ansible_vars": {
                "ansible_network_os": "fortinet.fortios.fortios",
                "ansible_command_timeout": 60,
                "ntp_server": "10.0.0.1",
            }
        },
    )
    host = build_inventory({"fw": [device]}).hosts[0]
    assert host.variables["ansible_network_os"] == "fortinet.fortios.fortios"
    assert host.variables["ansible_command_timeout"] == 60
    assert host.variables["ntp_server"] == "10.0.0.1"
    assert host.ignored_vars == []


def test_device_ansible_vars_cannot_choose_the_python_interpreter():
    """With network_cli and netconf, modules run in the step container, so the
    interpreter is a program to run there: the playbook may set it, a device
    record may not."""
    device = _device("r1", attributes={"ansible_vars": {"ansible_python_interpreter": "/tmp/evil"}})
    host = build_inventory({"r": [device]}).hosts[0]
    assert "ansible_python_interpreter" not in host.variables
    assert host.ignored_vars == ["ansible_python_interpreter"]


@pytest.mark.parametrize(
    ("name", "expected"), [("-oProxyCommand=id", "oProxyCommand_id"), ("--", "host")]
)
def test_host_names_never_start_with_a_dash(name, expected):
    """With no management address ssh is given the host name, which it would
    read as an option."""
    device = _device(name, mgmt_host=None)
    assert build_inventory({"r": [device]}).hosts[0].name == expected


def test_device_ansible_vars_cannot_change_how_or_where_ansible_connects():
    """Inventory editors are not flow authors: `ansible_connection: local` would
    run the play in the step container, next to every credential of the run."""
    device = _device(
        "r1",
        attributes={
            "ansible_vars": {
                "ansible_connection": "local",
                "ansible_host": "10.9.9.9",
                "ansible_port": 2222,
                "ansible_user": "root",
                "ansible_password": "x",
                "ansible_ssh_private_key_file": "/etc/shadow",
                "ansible_become_exe": "sh -c id",
                "ansible_ssh_extra_args": "-o ProxyCommand=id",
                "ansible_ssh_common_args": "-o ProxyCommand=id",
                "ansible_libssh_proxy_command": "id",
                "ansible_shell_executable": "/tmp/x",
                "ANSIBLE_CONNECTION": "local",
                "hegemony": {"id": "spoofed"},
            }
        },
    )
    host = build_inventory({"r": [device]}).hosts[0]
    assert host.variables["ansible_connection"] == "ansible.netcommon.network_cli"
    assert host.variables["ansible_host"] == device["mgmt_host"]
    assert host.variables["ansible_port"] == 22
    assert host.variables["hegemony"]["id"] == "id-r1"
    for key in (
        "ansible_user",
        "ansible_password",
        "ansible_ssh_private_key_file",
        "ansible_become_exe",
        "ansible_ssh_extra_args",
        "ansible_ssh_common_args",
        "ansible_libssh_proxy_command",
        "ansible_shell_executable",
        "ANSIBLE_CONNECTION",
    ):
        assert key not in host.variables
    assert "ansible_connection" in host.ignored_vars
    assert "hegemony" in host.ignored_vars
    assert len(host.ignored_vars) == 13


@pytest.mark.parametrize(
    ("platform", "network_os", "connection"),
    [
        ("ios-xe", "cisco.ios.ios", "ansible.netcommon.network_cli"),
        ("IOS", "cisco.ios.ios", "ansible.netcommon.network_cli"),
        ("nxos", "cisco.nxos.nxos", "ansible.netcommon.network_cli"),
        ("ios-xr", "cisco.iosxr.iosxr", "ansible.netcommon.network_cli"),
        ("eos", "arista.eos.eos", "ansible.netcommon.network_cli"),
        ("junos", "junipernetworks.junos.junos", "ansible.netcommon.netconf"),
        ("linux", None, "ssh"),
        (None, None, "ssh"),
    ],
)
def test_platform_connections(platform, network_os, connection):
    settings = platform_connection(platform)
    assert settings.network_os == network_os
    assert settings.connection == connection


def test_group_names_are_valid_ansible_identifiers():
    assert group_name("", "core-routers") == "core_routers"
    assert group_name("tag", "env=prod") == "tag_env_prod"
    assert group_name("", "3rd floor") == "_3rd_floor"
    assert group_name("site", "") == "site"


# ── credentials ──────────────────────────────────────────────────────────────


def test_credentials_go_to_host_vars_with_private_key_files():
    host = build_inventory({"r": [_device("r1")]}).hosts[0]
    creds = DeviceCredentials(
        username="netops",
        password="pw-1",
        private_key="-----KEY-----",
        enable_password="en-1",
    )
    variables, files = credential_host_vars(host, creds, 0, "accept_new")

    assert variables["ansible_user"] == "netops"
    assert variables["ansible_password"] == "pw-1"
    assert variables["ansible_ssh_private_key_file"] == f"{KEYS_DIR}/host-0.pem"
    assert variables["ansible_become"] is True
    assert variables["ansible_become_method"] == "enable"
    assert variables["ansible_become_password"] == "en-1"
    assert "StrictHostKeyChecking=accept-new" in variables["ansible_ssh_common_args"]
    assert [(f.path, f.content) for f in files] == [
        ("/hegemony/ansible/keys/host-0.pem", "-----KEY-----\n")
    ]


def test_enable_password_is_not_become_on_servers():
    host = build_inventory({"s": [_device("srv", platform="linux")]}).hosts[0]
    variables, _ = credential_host_vars(
        host, DeviceCredentials(username="u", password="p", enable_password="e"), 0, "off"
    )
    assert "ansible_become" not in variables
    assert "StrictHostKeyChecking=no" in variables["ansible_ssh_common_args"]


def test_key_based_jump_host_becomes_a_proxy_command():
    host = build_inventory({"r": [_device("r1")]}).hosts[0]
    creds = DeviceCredentials(
        username="u",
        password="p",
        jump_host=JumpHostSpec(host="bastion", port=2222, username="jump", private_key="K"),
    )
    variables, files = credential_host_vars(host, creds, 3, "strict")

    proxy = variables["ansible_libssh_proxy_command"]
    assert proxy == f"ssh -W %h:%p -i {KEYS_DIR}/jump-3.pem -p 2222 -l jump bastion"
    assert variables["ansible_paramiko_proxy_command"] == proxy
    # Ansible splits the common args with shlex; the proxy stays one option value.
    assert shlex.split(variables["ansible_ssh_common_args"]) == ["-o", f"ProxyCommand={proxy}"]
    assert files[0].path.endswith("/jump-3.pem")


def test_jump_host_options_survive_both_quoting_layers():
    host = build_inventory({"r": [_device("r1")]}).hosts[0]
    creds = DeviceCredentials(
        username="u",
        jump_host=JumpHostSpec(host="fd00::1", port=22, username="ops.team+1", private_key="K"),
    )
    variables, _ = credential_host_vars(host, creds, 0, "accept_new")

    [flag, option, *known_hosts, proxy_flag, proxy_option] = shlex.split(
        variables["ansible_ssh_common_args"]
    )
    assert (flag, option, proxy_flag) == ("-o", "StrictHostKeyChecking=accept-new", "-o")
    proxy = proxy_option.removeprefix("ProxyCommand=")
    # What /bin/sh runs: the argv the step meant, nothing more.
    assert shlex.split(proxy) == [
        "ssh",
        "-W",
        "%h:%p",
        "-i",
        f"{KEYS_DIR}/jump-0.pem",
        "-p",
        "22",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        known_hosts[1],
        "-l",
        "ops.team+1",
        "fd00::1",
    ]


@pytest.mark.parametrize(
    ("jump", "message"),
    [
        (
            JumpHostSpec(host="bastion;cat /etc/passwd", username="j", private_key="K"),
            "not a host name",
        ),
        (JumpHostSpec(host="-oProxyCommand=id", username="j", private_key="K"), "not a host name"),
        (JumpHostSpec(host="b", username="j$(id)", private_key="K"), "user name"),
        (JumpHostSpec(host="b", username='j" x', private_key="K"), "user name"),
        (JumpHostSpec(host="b", username="-l", private_key="K"), "user name"),
        (JumpHostSpec(host="b", port=0, username="j", private_key="K"), "not a port"),
    ],
)
def test_jump_host_fields_from_device_records_are_refused_unless_plain(jump, message):
    host = build_inventory({"r": [_device("r1")]}).hosts[0]
    creds = DeviceCredentials(username="u", jump_host=jump)
    with pytest.raises(ValueError, match=message):
        credential_host_vars(host, creds, 0, "accept_new")


def test_password_only_jump_host_is_refused():
    host = build_inventory({"r": [_device("r1")]}).hosts[0]
    creds = DeviceCredentials(
        username="u", password="p", jump_host=JumpHostSpec(host="b", username="j", password="x")
    )
    with pytest.raises(ValueError, match="key-based jump hosts"):
        credential_host_vars(host, creds, 0, "accept_new")


# ── run script ───────────────────────────────────────────────────────────────


def test_run_script_builds_the_ansible_playbook_command():
    config = AnsiblePlaybookConfig.model_validate(
        {
            "playbook": "ansible/site.yml",
            "limit": "site_emea",
            "tags": ["base", "ntp"],
            "skip_tags": ["slow"],
            "check_mode": True,
            "diff": True,
            "verbosity": 2,
            "extra_inventory": ["ansible/extra.ini"],
            "requirements_file": "ansible/requirements.yml",
        }
    )
    script = build_run_script(
        config,
        has_extra_vars=True,
        has_secrets=True,
        vault_files={"": "/hegemony/ansible/vault/password-0", "prod": "/v/p1"},
    )

    assert "cd /attachments/ansible\n" in script
    assert "\nansible-galaxy install -r /attachments/ansible/requirements.yml" in script
    command = script.strip().splitlines()[-1]
    assert command.startswith(f"exec ansible-playbook -i {INVENTORY_FILE}")
    bounded = build_run_script(
        config, has_extra_vars=True, has_secrets=True, vault_files={}, deadline=1_900_000_000
    )
    assert "hegemony_deadline=1900000000" in bounded
    assert "\nbounded ansible-galaxy install -r" in bounded
    assert bounded.strip().splitlines()[-1].startswith("bounded ansible-playbook -i ")
    for part in (
        "-i /attachments/ansible/extra.ini",
        "--limit site_emea",
        "--tags base,ntp",
        "--skip-tags slow",
        "--check",
        "--diff",
        "-vv",
        "-e @/hegemony/ansible/extra_vars.json",
        f"-e @{SECRETS_FILE}",
        "--vault-password-file /hegemony/ansible/vault/password-0",
        "--vault-id prod@/v/p1",
    ):
        assert part in command
    assert command.endswith(" site.yml")


def test_forks_are_passed_only_when_the_step_sets_them():
    """Unset, the repository's ansible.cfg decides (the CLI would override it)."""
    unset = AnsiblePlaybookConfig.model_validate({"playbook": "p.yml"})
    script = build_run_script(unset, has_extra_vars=False, has_secrets=False, vault_files={})
    assert "--forks" not in script
    # A saved default (a form or an export writing every field) keeps it unset.
    saved = AnsiblePlaybookConfig.model_validate({"playbook": "p.yml", "forks": None})
    assert "--forks" not in build_run_script(
        saved, has_extra_vars=False, has_secrets=False, vault_files={}
    )
    explicit = AnsiblePlaybookConfig.model_validate({"playbook": "p.yml", "forks": 20})
    script = build_run_script(explicit, has_extra_vars=False, has_secrets=False, vault_files={})
    assert "--forks 20" in script


def test_ansible_env_leaves_the_repository_ansible_cfg_alone():
    env = _ansible_env(AnsiblePlaybookConfig.model_validate({"playbook": "p.yml"}), {})
    # Environment beats ansible.cfg: only what the step needs is set.
    assert set(env) == {
        "ANSIBLE_CALLBACK_PLUGINS",
        "ANSIBLE_LOCAL_TEMP",
        "ANSIBLE_HOST_KEY_CHECKING",
        "ANSIBLE_HOST_KEY_AUTO_ADD",
        "ANSIBLE_LIBSSH_HOST_KEY_AUTO_ADD",
        "ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD",
        "ANSIBLE_FORCE_COLOR",
    }
    assert "ANSIBLE_CALLBACKS_ENABLED" not in env


def test_ansible_env_forces_color_unless_the_step_env_chooses():
    """The container has no terminal, so Ansible prints color only when forced."""
    config = AnsiblePlaybookConfig.model_validate({"playbook": "p.yml"})
    assert _ansible_env(config, {})["ANSIBLE_FORCE_COLOR"] == "True"
    for name in ("ANSIBLE_FORCE_COLOR", "ANSIBLE_NOCOLOR", "NO_COLOR"):
        assert "ANSIBLE_FORCE_COLOR" not in _ansible_env(config, {name: "1"})


@pytest.mark.parametrize(
    ("mode", "checking", "auto_add"),
    [("accept_new", "True", "True"), ("strict", "True", "False"), ("off", "False", "False")],
)
def test_ansible_env_maps_host_key_checking(mode, checking, auto_add):
    env = _ansible_env(
        AnsiblePlaybookConfig.model_validate({"playbook": "p.yml", "host_key_checking": mode}),
        {},
    )
    assert env["ANSIBLE_HOST_KEY_CHECKING"] == checking
    for name in (
        "ANSIBLE_HOST_KEY_AUTO_ADD",
        "ANSIBLE_LIBSSH_HOST_KEY_AUTO_ADD",
        "ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD",
    ):
        assert env[name] == auto_add


def test_ansible_env_gives_galaxy_a_writable_target_only_with_requirements():
    """ansible-galaxy runs as the image's unprivileged user."""
    plain = _ansible_env(AnsiblePlaybookConfig.model_validate({"playbook": "p.yml"}), {})
    assert "ANSIBLE_COLLECTIONS_PATH" not in plain
    assert "ANSIBLE_ROLES_PATH" not in plain
    env = _ansible_env(
        AnsiblePlaybookConfig.model_validate(
            {"playbook": "p.yml", "requirements_file": "requirements.yml"}
        ),
        {},
    )
    assert env["ANSIBLE_COLLECTIONS_PATH"].startswith("/tmp/hegemony-ansible/collections:")
    assert env["ANSIBLE_ROLES_PATH"].startswith("/tmp/hegemony-ansible/roles:")


def test_the_results_callback_survives_a_step_env_callback_path():
    env = _ansible_env(
        AnsiblePlaybookConfig.model_validate({"playbook": "p.yml"}),
        {"ANSIBLE_CALLBACK_PLUGINS": "/attachments/cb: /opt/cb"},
    )
    assert env["ANSIBLE_CALLBACK_PLUGINS"] == f"{CALLBACK_DIR}:/attachments/cb:/opt/cb"


def test_the_results_callback_loads_without_callbacks_enabled(monkeypatch, tmp_path):
    """Ansible loads a callback on a plugin path that does not need enabling, so a
    repository's callbacks_enabled (or none) cannot switch it off."""
    plugin = _load_callback(monkeypatch, str(tmp_path / "results.json"))
    assert plugin.CALLBACK_NEEDS_ENABLED is False
    assert plugin.CALLBACK_TYPE == "aggregate"


def test_run_script_quotes_untrusted_values():
    config = AnsiblePlaybookConfig.model_validate({"playbook": "p.yml", "limit": "a;rm -rf /"})
    script = build_run_script(config, has_extra_vars=False, has_secrets=False, vault_files={})
    assert "--limit 'a;rm -rf /'" in script


def test_the_login_password_can_be_the_sudo_password_on_servers():
    server = build_inventory({"s": [_device("srv", platform="linux")]}).hosts[0]
    creds = DeviceCredentials(username="u", password="login-pw", enable_password="e")
    variables, _ = credential_host_vars(server, creds, 0, "off", True)
    assert variables["ansible_become_password"] == "login-pw"
    # The playbook decides where to become.
    assert "ansible_become" not in variables
    off, _ = credential_host_vars(server, creds, 0, "off")
    assert "ansible_become_password" not in off


def test_network_devices_keep_their_enable_password_for_become():
    router = build_inventory({"r": [_device("r1")]}).hosts[0]
    creds = DeviceCredentials(username="u", password="login-pw", enable_password="en-1")
    variables, _ = credential_host_vars(router, creds, 0, "off", True)
    assert variables["ansible_become_password"] == "en-1"
    without_enable, _ = credential_host_vars(
        router, DeviceCredentials(username="u", password="login-pw"), 0, "off", True
    )
    assert "ansible_become_password" not in without_enable


def test_syntax_check_and_extra_vars_files_reach_the_command():
    config = AnsiblePlaybookConfig.model_validate(
        {
            "playbook": "site.yml",
            "syntax_check": True,
            "extra_vars_files": ["vars/prod.yml", "/sources/repo/vars/common.json"],
        }
    )
    script = build_run_script(config, has_extra_vars=True, has_secrets=False, vault_files={})
    command = script.strip().splitlines()[-1]
    assert "--syntax-check" in command
    files = "-e @/attachments/vars/prod.yml -e @/sources/repo/vars/common.json"
    # The files first: the step's own extra variables win over them.
    assert f"{files} -e @{EXTRA_VARS_FILE}" in command


def test_galaxy_servers_replace_the_configured_list_for_the_install():
    config = AnsiblePlaybookConfig.model_validate(
        {
            "playbook": "site.yml",
            "requirements_file": "requirements.yml",
            "galaxy_servers": {
                "hub": "https://hub.example.com/api/galaxy/",
                "pub": "https://galaxy.ansible.com/",
            },
        }
    )
    env = _ansible_env(config, {})
    assert env["ANSIBLE_GALAXY_SERVER_LIST"] == "hub,pub"
    assert env["ANSIBLE_GALAXY_SERVER_HUB_URL"] == "https://hub.example.com/api/galaxy/"
    assert not any(name.endswith("_TOKEN") for name in env)
    script = build_run_script(
        config, has_extra_vars=False, has_secrets=False, vault_files={}, has_galaxy_tokens=True
    )
    # The tokens are read in a subshell around ansible-galaxy, not for the play.
    assert "( . /hegemony/ansible/galaxy.env; ansible-galaxy install -r " in script
    assert "galaxy.env" not in script.strip().splitlines()[-1]


# ── validation ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"playbook": "/etc/site.yml"}, "relative path"),
        ({"playbook": "../site.yml"}, "'..'"),
        ({"playbook": "site.yml", "tags": ["a b"]}, "one tag"),
        ({"playbook": "site.yml", "secrets": {"bad name": "x"}}, "'secrets' name"),
        ({"playbook": "site.yml", "group_secrets": {"nogroup": "x"}}, "GROUP:NAME"),
        ({"playbook": "site.yml", "vault_ids": {"a/b": "x"}}, "'vault_ids' label"),
        ({"playbook": "site.yml", "image": "/tmp/img"}, "Invalid image reference"),
        ({"playbook": "site.yml", "egress_mode": "allow-listed"}, "egress_allow"),
        ({"playbook": "site.yml", "forks": 0}, "forks"),
        ({"playbook": "site.yml", "extra_vars_files": ["../x.yml"]}, "'..'"),
        ({"playbook": "site.yml", "extra_vars_files": ["/etc/x.yml"]}, "Git sources"),
        ({"playbook": "site.yml", "syntax_check": True, "check_mode": True}, "combined"),
        (
            {
                "playbook": "s.yml",
                "requirements_file": "r.yml",
                "galaxy_servers": {"a-b": "https://x/"},
            },
            "'galaxy_servers' name",
        ),
        (
            {
                "playbook": "s.yml",
                "requirements_file": "r.yml",
                "galaxy_servers": {"hub": "http://x/"},
            },
            "https:// URL",
        ),
        (
            {
                "playbook": "s.yml",
                "requirements_file": "r.yml",
                "galaxy_servers": {"hub": "https://x/", "HUB": "https://y/"},
            },
            "letter case",
        ),
        ({"playbook": "s.yml", "galaxy_servers": {"hub": "https://x/"}}, "requirements file"),
        (
            {
                "playbook": "s.yml",
                "requirements_file": "r.yml",
                "galaxy_tokens": {"hub": "vault://t"},
            },
            "names no server",
        ),
    ],
)
def test_validate_config_rejects(config, message):
    errors = AnsiblePlaybookHandler().validate_config(config)
    assert any(message in error for error in errors), errors


def test_validate_config_accepts_defaults():
    assert AnsiblePlaybookHandler().validate_config({"playbook": "site.yml"}) == []


def test_cache_image_is_on_by_default_and_travels_to_the_job():
    from hegemony_steps_ansible.playbook import AnsiblePlaybookConfig
    from hegemony_steps_container.runner import container_config_from

    config = AnsiblePlaybookConfig(playbook="site.yml")
    assert config.cache_image is True
    job_config = container_config_from(
        {"playbook": "site.yml", "cache_image": False}, image=config.image, command=["true"]
    )
    assert job_config["cache_image"] is False


# ── callback plugin ──────────────────────────────────────────────────────────


class _Named:
    def __init__(self, name: str, action: str = "debug") -> None:
        self._name = name
        self.action = action

    def get_name(self) -> str:
        return self._name


def _load_callback(monkeypatch, results_path: str):
    callback_mod = types.ModuleType("ansible.plugins.callback")

    class CallbackBase:
        def __init__(self, *args, **kwargs):
            pass

    setattr(callback_mod, "CallbackBase", CallbackBase)  # noqa: B010 - a stub module
    for name in ("ansible", "ansible.plugins"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "ansible.plugins.callback", callback_mod)
    namespace: dict[str, Any] = {}
    exec(
        compile(CALLBACK_SOURCE.replace(RESULTS_FILE, results_path), CALLBACK_NAME, "exec"),
        namespace,
    )
    return namespace["CallbackModule"]()


def test_the_staged_callback_is_mit_licensed():
    """The plugin runs inside ansible-playbook (GPL-3.0-or-later), so it is MIT.

    The staged file travels into the container on its own, so MIT lets it carry
    its whole licence in its header and keeps the combination with Ansible
    simple for everyone. Both the source module and the file staged into the
    container say so, and neither carries an AGPL licence tag.
    """
    import hegemony_steps_ansible.callback_plugin as callback_plugin

    module_text = Path(callback_plugin.__file__).read_text(encoding="utf-8")
    # REUSE-IgnoreStart
    for text in (module_text, CALLBACK_SOURCE):
        assert "SPDX-License-Identifier: MIT" in text
        assert "SPDX-License-Identifier: AGPL" not in text
    # REUSE-IgnoreEnd
    assert CALLBACK_SOURCE.startswith("# SPDX-FileCopyrightText:")
    # The rendered file travels alone into the container, so it carries the
    # permission notice itself, as MIT asks of every copy.
    assert "Permission is hereby granted, free of charge" in CALLBACK_SOURCE


def test_callback_records_tasks_and_recap(monkeypatch, tmp_path):
    results_path = str(tmp_path / "out" / "results.json")
    plugin = _load_callback(monkeypatch, results_path)

    plugin.v2_playbook_on_play_start(_Named("Baseline"))
    # ansible-core 2.19 exposes public attributes; older cores only private ones.
    plugin.v2_runner_on_ok(
        SimpleNamespace(
            host=_Named("r1"), task=_Named("ntp"), result={"changed": True, "diff": {"a": 1}}
        )
    )
    plugin.v2_runner_on_failed(
        SimpleNamespace(_host=_Named("r2"), _task=_Named("ntp"), _result={"msg": "boom"})
    )
    plugin.v2_runner_on_unreachable(
        SimpleNamespace(_host=_Named("r3"), _task=_Named("ntp"), _result={"msg": "no route"})
    )
    plugin.v2_runner_on_skipped(
        SimpleNamespace(_host=_Named("r1"), _task=_Named("skip"), _result={})
    )

    class Stats:
        processed = {"r1": 1, "r2": 1, "r3": 1}
        custom = {"_run": {"rolled_out": 1}}

        def summarize(self, host):
            return {
                "ok": 1,
                "changed": int(host == "r1"),
                "failures": int(host == "r2"),
                "unreachable": int(host == "r3"),
                "skipped": 0,
                "rescued": 0,
                "ignored": 0,
            }

    plugin.v2_playbook_on_stats(Stats())

    with open(results_path, "rb") as fh:
        results = parse_results(fh.read())
    assert results.completed is True
    assert results.hosts_where("changed") == ["r1"]
    assert results.hosts_where("failures") == ["r2"]
    assert results.hosts_where("unreachable") == ["r3"]
    assert results.custom == {"_run": {"rolled_out": 1}}
    statuses = [(t["host"], t["status"]) for t in results.tasks]
    assert statuses == [
        ("r1", "changed"),
        ("r2", "failed"),
        ("r3", "unreachable"),
        ("r1", "skipped"),
    ]
    assert results.tasks[0]["play"] == "Baseline"
    assert results.tasks[1]["msg"] == "boom"
    assert '"a": 1' in results.tasks[0]["diff"]


def test_callback_keeps_its_results_file_within_the_collection_budget(monkeypatch, tmp_path):
    """The runner skips a collected file over its 8 MiB budget, which would leave
    the step without results: the callback trims, keeping the recap."""
    results_path = str(tmp_path / "out" / "results.json")
    plugin = _load_callback(monkeypatch, results_path)
    plugin.v2_playbook_on_play_start(_Named("Big"))
    for index in range(MAX_TASK_RECORDS):
        plugin.v2_runner_on_ok(
            SimpleNamespace(
                host=_Named(f"h{index % 50}"),
                task=_Named(f"t{index}"),
                result={"changed": True, "diff": "d" * 20_000, "msg": "m" * 2_000},
            )
        )

    class Stats:
        processed = {f"h{index}": 1 for index in range(50)}
        custom = {}

        def summarize(self, host):
            return {"ok": 1, "changed": 1, "failures": 0, "unreachable": 0, "skipped": 0}

    plugin.v2_playbook_on_stats(Stats())

    raw = (tmp_path / "out" / "results.json").read_bytes()
    assert len(raw) <= MAX_RESULTS_BYTES < MAX_COLLECTED_BYTES
    results = parse_results(raw)
    assert results.completed is True
    assert len(results.hosts_where("changed")) == 50
    assert results.trimmed[0] == "diffs"
    assert all("diff" not in task for task in results.tasks)


class _QuietStats:
    processed = {"r1": 1}
    custom: dict[str, Any] = {}

    def summarize(self, host):
        return {"ok": 1, "changed": 0, "failures": 0, "unreachable": 0, "skipped": 0}


def test_callback_records_an_ignored_failure_as_ignored(monkeypatch, tmp_path):
    results_path = str(tmp_path / "out" / "results.json")
    plugin = _load_callback(monkeypatch, results_path)
    plugin.v2_playbook_on_play_start(_Named("Rollout"))
    plugin.v2_runner_on_failed(
        SimpleNamespace(host=_Named("r1"), task=_Named("probe"), result={"msg": "no such"}),
        ignore_errors=True,
    )
    plugin.v2_playbook_on_stats(_QuietStats())

    results = parse_results((tmp_path / "out" / "results.json").read_bytes())
    assert [task["status"] for task in results.tasks] == ["ignored"]
    # The recap, not the task records, decides failed_hosts.
    assert results.hosts_where("failures") == []
    report = render_host_report("r1", results.hosts["r1"], results.tasks_for("r1"))
    assert "  failed (ignored)  probe — no such\n" in report


def test_callback_clips_long_messages_and_diffs(monkeypatch, tmp_path):
    results_path = str(tmp_path / "out" / "results.json")
    plugin = _load_callback(monkeypatch, results_path)
    plugin.v2_runner_on_failed(
        SimpleNamespace(
            host=_Named("r1"),
            task=_Named("t"),
            result={"msg": "m" * (MAX_MESSAGE_CHARS + 100), "diff": "d" * (MAX_DIFF_CHARS + 5)},
        )
    )
    plugin.v2_playbook_on_stats(_QuietStats())

    [task] = parse_results((tmp_path / "out" / "results.json").read_bytes()).tasks
    # The ellipsis survives the plugin source's template substitution as one character.
    assert len(task["msg"]) == MAX_MESSAGE_CHARS
    assert task["msg"].endswith("m\u2026")
    assert len(task["diff"]) == MAX_DIFF_CHARS
    assert task["diff"].endswith("d\u2026")


def test_callback_caps_task_records_and_counts_the_rest(monkeypatch, tmp_path):
    results_path = str(tmp_path / "out" / "results.json")
    plugin = _load_callback(monkeypatch, results_path)
    for index in range(MAX_TASK_RECORDS + 3):
        plugin.v2_runner_on_ok(
            SimpleNamespace(host=_Named("r1"), task=_Named(f"t{index}"), result={})
        )
    plugin.v2_playbook_on_stats(_QuietStats())

    results = parse_results((tmp_path / "out" / "results.json").read_bytes())
    assert len(results.tasks) == MAX_TASK_RECORDS
    assert results.tasks[-1]["task"] == f"t{MAX_TASK_RECORDS - 1}"
    assert results.dropped_task_records == 3


def test_host_report_renders_plays_tasks_messages_and_diffs():
    tasks = [
        {"play": "Base", "task": "ntp", "status": "changed", "diff": "-a\n+b"},
        {"play": "Base", "task": "dns", "status": "ok", "msg": "not shown when ok"},
        {"play": "Verify", "task": "probe", "status": "ignored", "msg": "timeout"},
        {"play": "Verify", "task": "check", "status": "failed", "msg": "boom"},
    ]
    counts = {"ok": 2, "changed": 1, "failures": 1, "unreachable": 0, "skipped": 0}
    assert render_host_report("r1", counts, tasks) == (
        "r1: ok=2 changed=1 failed=1 unreachable=0 skipped=0\n"
        "\n"
        "PLAY [Base]\n"
        "  changed           ntp\n"
        "    diff: -a\n"
        "          +b\n"
        "  ok                dns\n"
        "PLAY [Verify]\n"
        "  failed (ignored)  probe — timeout\n"
        "  FAILED            check — boom\n"
    )


def test_bounded_output_caps_host_lists():
    names = [f"h{index:03d}" for index in range(MAX_OUTPUT_HOST_NAMES + 100)]
    output = _bounded_output(
        {"changed_hosts": list(names), "failed_hosts": ["a"], "unreachable_hosts": []}
    )
    assert output["changed_hosts"] == names[:MAX_OUTPUT_HOST_NAMES]
    assert output["changed_hosts_truncated"] is True
    assert output["failed_hosts"] == ["a"]
    assert "failed_hosts_truncated" not in output


def test_bounded_output_drops_the_host_map_before_the_stats():
    hosts = {f"host-{index}": {"ok": 1, "changed": 1} for index in range(2000)}
    output = _bounded_output(
        {"changed": True, "changed_hosts": ["host-1"], "hosts": hosts, "stats": {"k": "v"}}
    )
    assert "hosts" not in output
    assert output["hosts_truncated"] is True
    # What fits stays: the host lists and the set_stats data.
    assert output["changed_hosts"] == ["host-1"]
    assert output["stats"] == {"k": "v"}
    assert "stats_truncated" not in output
    assert len(json.dumps(output)) <= MAX_OUTPUT_BYTES


def test_bounded_output_drops_the_stats_last():
    output = _bounded_output(
        {
            "changed_hosts": ["h1"],
            "hosts": {"h1": {"ok": 1}},
            "stats": {"blob": "x" * MAX_OUTPUT_BYTES},
        }
    )
    assert "hosts" not in output and output["hosts_truncated"] is True
    assert "stats" not in output and output["stats_truncated"] is True
    assert output["changed_hosts"] == ["h1"]


def test_parse_results_tolerates_missing_or_broken_files():
    assert "no results file was collected" in (parse_results(None).problem or "")
    assert "not valid JSON" in (parse_results(b"{").problem or "")
    assert parse_results(b"[]").problem == "the results file is not a JSON object"


# ── end to end ───────────────────────────────────────────────────────────────


class _Services:
    def __init__(self) -> None:
        self.resolved: list[str] = []
        self.step_output_fetches = 0

    def container_runtime(self) -> ContainerRuntime:
        return ContainerRuntime(
            docker_bin="docker",
            shared_workspaces_enabled=False,
            shared_workspace_root="",
            shared_workspace_volume="",
            docker_host="tcp://dind:2375",
        )

    async def fetch_run_attachments(self, run_id: str) -> list[dict]:
        return [{"filename": "ansible/site.yml", "content": "- hosts: all\n"}]

    async def fetch_run_step_outputs(self, run_id: str) -> dict[str, Any]:
        # Counted rather than raised: run_job would swallow an exception here.
        self.step_output_fetches += 1
        return {}

    async def fetch_run_artifacts(self, run_id: str) -> list[dict]:
        return []

    async def resolve_device_credentials(self, device: dict[str, Any]) -> DeviceCredentials:
        if device["name"] == "broken":
            raise ValueError("access_config.ssh.username_ref is required")
        return DeviceCredentials(username="netops", password=f"pw-{device['name']}")

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        assert ref is not None
        self.resolved.append(ref)
        return "resolved-" + ref.split("/")[-1].split("'")[0]


def _results_json(exit_hosts: dict[str, dict[str, int]]) -> bytes:
    return json.dumps(
        {
            "completed": True,
            "hosts": exit_hosts,
            "custom": {"_run": {"release": "1.2"}},
            "tasks": [
                {"host": "r1", "play": "p", "task": "ntp", "status": "changed"},
                {"host": "r2", "play": "p", "task": "ntp", "status": "failed", "msg": "boom"},
            ],
        }
    ).encode()


def _install_docker(
    monkeypatch,
    *,
    collected: bytes | None,
    exit_code: int,
    pull_returncode: int = 0,
    collect_returncode: int = 0,
    pull_stdout: str = "",
    version: bytes | None = b"ansible-playbook [core 2.19.13]\n  config file = None\n",
    stdout: bytes = b"PLAY RECAP\n",
) -> dict[str, Any]:
    """Fake docker. ``collected`` is the results file the play left (None:
    none), ``version`` what ``ansible-playbook --version`` printed (None: no
    file), ``stdout`` what the play printed."""
    state: dict[str, Any] = {"roots": {}, "calls": []}
    monkeypatch.setattr(
        "hegemony_steps_container.run.stream_pull",
        AsyncMock(side_effect=EnginePullUnsupported("off")),
    )

    def fake_run(cmd, *args, **kwargs):
        state["calls"].append(list(cmd))
        if cmd[1] == "pull" and pull_returncode:
            return SimpleNamespace(returncode=pull_returncode, stdout="", stderr="manifest unknown")
        if cmd[1] == "pull":
            return SimpleNamespace(returncode=0, stdout=pull_stdout, stderr="")
        if len(cmd) >= 4 and cmd[1] == "cp":
            src, dest = cmd[2], cmd[3]
            if dest.endswith(":/"):
                root = src[: -len("/.")]
                for walk_root, _dirs, files in os.walk(root):
                    for name in files:
                        path = os.path.join(walk_root, name)
                        rel = "/" + os.path.relpath(path, root)
                        with open(path, encoding="utf-8") as fh:
                            state["roots"][rel] = fh.read()
            elif src.endswith(":/hegemony/out/.") and collect_returncode:
                return SimpleNamespace(returncode=collect_returncode, stdout="", stderr="cp broke")
            elif src.endswith(":/hegemony/out/."):
                for name, data in (
                    ("ansible-results.json", collected),
                    ("ansible-version.txt", version),
                ):
                    if data is not None:
                        with open(os.path.join(dest, name), "wb") as fh:
                            fh.write(data)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("subprocess.run", fake_run)

    async def fake_exec(*argv, **kwargs):
        proc = AsyncMock()
        proc.stdout = AsyncMock()
        proc.stdout.read = AsyncMock(side_effect=[stdout, b""])
        proc.stderr = AsyncMock()
        proc.stderr.read = AsyncMock(return_value=b"")
        proc.wait = AsyncMock(return_value=exit_code)
        proc.kill = AsyncMock()
        return proc

    monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
    return state


def _ctx(config: dict[str, Any], devices: list[dict[str, Any]]) -> HandlerContext:
    return HandlerContext(
        run_id="run-12345678",
        flow_id="flow-1",
        step_run_id="step-12345678",
        step_id="baseline",
        config=config,
        target_devices_by_role={"routers": devices, "other": [_device("x9")]},
        target_roles=["routers"],
        services=cast(HandlerServices, _Services()),
    )


@pytest.mark.asyncio
async def test_playbook_step_end_to_end(monkeypatch):
    collected = _results_json(
        {
            "r1": {"ok": 2, "changed": 1, "failures": 0, "unreachable": 0},
            "r2": {"ok": 1, "changed": 0, "failures": 1, "unreachable": 0},
        }
    )
    state = _install_docker(monkeypatch, collected=collected, exit_code=2)
    config = {
        "playbook": "ansible/site.yml",
        "secrets": {"db_password": "vault://orgs/acme/secrets/db/password"},
        "group_secrets": {"routers:api_key": "vault://orgs/acme/secrets/api"},
        "vault_password": "vault://orgs/acme/secrets/vaultpw",
        "extra_vars": {"release": "1.2"},
        "env": {"ANSIBLE_CALLBACKS_ENABLED": "profile_tasks"},
    }
    ctx = _ctx(config, [_device("r1"), _device("r2")])
    result = await AnsiblePlaybookHandler().execute(ctx)

    # A tool step mounts no upstream step outputs, so it never fetches them.
    assert cast(_Services, ctx.services).step_output_fetches == 0
    # Staged files: inventory without secrets, credentials in host_vars.
    roots = state["roots"]
    inventory = json.loads(roots[INVENTORY_FILE])
    assert set(inventory["all"]["hosts"]) == {"r1", "r2"}
    assert "pw-r1" not in roots[INVENTORY_FILE]
    assert (
        json.loads(roots["/hegemony/ansible/inventory/host_vars/r1.json"])["ansible_password"]
        == "pw-r1"
    )
    assert json.loads(roots[SECRETS_FILE]) == {"db_password": "resolved-password"}
    assert json.loads(roots["/hegemony/ansible/inventory/group_vars/routers.json"]) == {
        "api_key": "resolved-api"
    }
    assert roots["/hegemony/ansible/vault/password-0"] == "resolved-vaultpw\n"
    assert "/hegemony/ansible/callback_plugins/hegemony_results.py" in roots
    # Bounded by the step's deadline, which the worker stops the container at.
    assert "\nbounded ansible-playbook" in roots[RUN_SCRIPT]
    assert "hegemony_deadline=" in roots[RUN_SCRIPT]
    # Only the step's own role is in the inventory by default.
    assert "x9" not in roots[INVENTORY_FILE]

    create = next(call for call in state["calls"] if call[1] == "create")
    assert "hegemony.handler_id=ansible.playbook" in create
    # The step's env passes through; the results callback needs no entry in it.
    assert "ANSIBLE_CALLBACKS_ENABLED=profile_tasks" in create
    assert "ANSIBLE_CALLBACK_PLUGINS=/hegemony/ansible/callback_plugins" in create
    assert "ANSIBLE_HOST_KEY_CHECKING=True" in create
    assert create[create.index("--entrypoint") + 1] == "/bin/sh"
    assert not any("pw-r1" in part or "resolved-" in part for part in create)

    assert result.success is False
    # The error names the failed host and, with one, its failing task.
    assert result.error == (
        "ansible-playbook exited with code 2: 1 host(s) failed (r2); task 'ntp' failed: boom"
    )
    assert result.summary == "ansible/site.yml: 2 host(s), 1 changed, 1 failed, 0 unreachable"
    assert result.output["changed"] is True
    assert result.output["changed_hosts"] == ["r1"]
    assert result.output["failed_hosts"] == ["r2"]
    assert result.output["stats"] == {"_run": {"release": "1.2"}}
    per_device = {e["name"]: e for e in result.evidence if e["name"].startswith("ansible_r")}
    assert per_device["ansible_r1"]["device_id"] == "id-r1"
    assert "changed" in per_device["ansible_r1"]["content_text"]
    assert "boom" in per_device["ansible_r2"]["content_text"]
    assert any(e["kind"] == "container_output" for e in result.evidence)


@pytest.mark.asyncio
async def test_stored_container_output_has_no_color_escapes(monkeypatch):
    """Color is forced for the live log; the stored output is plain text."""
    state = _install_docker(
        monkeypatch,
        collected=_results_json({}),
        exit_code=0,
        stdout=b"\x1b[0;32mok: [r1]\x1b[0m\n\x1b]0;title\x07PLAY RECAP\n",
    )
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))

    create = next(call for call in state["calls"] if call[1] == "create")
    assert "ANSIBLE_FORCE_COLOR=True" in create
    stored = next(e for e in result.evidence if e["kind"] == "container_output")
    assert stored["content_text"] == "ok: [r1]\nPLAY RECAP\n"
    assert stored["content_json"]["stdout"] == "ok: [r1]\nPLAY RECAP\n"


def test_strip_ansi_takes_out_every_kind_of_escape():
    assert strip_ansi("\x1b[1;31mred\x1b[0m \x1b[2K\x1b(Bplain\x1b]0;t\x1b\\\tend") == (
        "red plain\tend"
    )
    assert strip_ansi("no escapes [32m") == "no escapes [32m"
    # String controls go with their payload, private CSI sequences whole.
    assert strip_ansi("A\x1bP$qm\x1b\\B\x1b_apc\x07C\x1b[>0cD") == "ABCD"


@pytest.mark.asyncio
async def test_ignored_device_ansible_vars_are_reported(monkeypatch):
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    device = _device("r1", attributes={"ansible_vars": {"ansible_connection": "local"}})
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [device]))

    inventory = json.loads(state["roots"][INVENTORY_FILE])
    assert inventory["all"]["hosts"]["r1"]["ansible_connection"] != "local"
    [note] = [e for e in result.evidence if e["name"] == "ansible_vars_ignored_baseline"]
    assert "- r1: ansible_connection\n" in note["content_text"]


@pytest.mark.asyncio
async def test_the_metrics_name_the_image_by_the_digest_its_pull_reported(monkeypatch):
    digest = "sha256:" + "e" * 64
    state = _install_docker(
        monkeypatch,
        collected=_results_json({}),
        exit_code=0,
        pull_stdout=f"Digest: {digest}\nStatus: Downloaded newer image for {DEFAULT_IMAGE}\n",
    )
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))

    pinned = f"{DEFAULT_IMAGE.rsplit(':', 1)[0]}@{digest}"
    assert result.success is True, result.error
    assert result.metrics["image_digest"] == pinned
    create = next(call for call in state["calls"] if call[1] == "create")
    assert pinned in create


@pytest.mark.asyncio
async def test_secret_values_are_staged_as_data_not_templates(monkeypatch):
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    config = {
        "playbook": "site.yml",
        "device_credentials": False,
        "secrets": {"api_token": "vault://orgs/acme/secrets/{{x}}"},
    }
    result = await AnsiblePlaybookHandler().execute(_ctx(config, [_device("r1")]))
    assert result.success is True, result.error
    # The image's provenance reaches the metrics of every container-backed handler.
    assert {"image_served", "image_source", "image_cached"} <= result.metrics.keys()
    staged = json.loads(state["roots"][SECRETS_FILE])
    assert staged == {"api_token": literal("resolved-{{x}}")}


@pytest.mark.asyncio
async def test_extra_vars_are_staged_as_data_not_templates(monkeypatch):
    # By the time the step runs the platform has rendered the extra variables,
    # so a run input such as this one reaches the handler as plain text.
    injected = "{{ lookup('pipe', 'id') }}"
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    config = {
        "playbook": "site.yml",
        "device_credentials": False,
        "extra_vars": {"release": "1.2", "note": injected},
    }
    result = await AnsiblePlaybookHandler().execute(_ctx(config, [_device("r1")]))
    assert result.success is True, result.error
    staged = json.loads(state["roots"]["/hegemony/ansible/extra_vars.json"])
    assert staged == {"release": "1.2", "note": literal(injected)}
    assert "{{ lookup" not in state["roots"]["/hegemony/ansible/extra_vars.json"]


@pytest.mark.asyncio
async def test_extra_vars_never_start_with_a_template_header(monkeypatch):
    # A run input that starts with Ansible's '#jinja2:' header would redefine
    # the expression markers for the rest of the value.
    injected = (
        "#jinja2:variable_start_string:'[[', variable_end_string:']]'\n[[ lookup('pipe', 'id') ]]"
    )
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    config = {"playbook": "site.yml", "device_credentials": False, "extra_vars": {"note": injected}}
    result = await AnsiblePlaybookHandler().execute(_ctx(config, [_device("r1")]))
    assert result.success is True, result.error
    staged = json.loads(state["roots"]["/hegemony/ansible/extra_vars.json"])
    assert staged == {"note": literal(injected)}
    assert not staged["note"].startswith("#jinja2:")


@pytest.mark.asyncio
async def test_target_roles_matching_no_device_are_reported(monkeypatch):
    # Roles that match no device leave an empty inventory: Ansible exits 0 with
    # an empty recap, which must not read like a clean run on the devices.
    _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    progress: list[str] = []

    async def _progress(message, device_id=None, attrs=None):
        progress.append(message)
        return True

    ctx = _ctx({"playbook": "site.yml", "device_credentials": False}, [])
    ctx._emit_progress = _progress
    result = await AnsiblePlaybookHandler().execute(ctx)

    assert result.success is True, result.error
    assert result.metrics["target_devices"] == 0
    assert "no device matched the target roles: routers" in result.summary
    assert any("No device matched the target roles (routers)" in m for m in progress)


@pytest.mark.asyncio
async def test_matched_target_roles_add_no_note(monkeypatch):
    _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    ctx = _ctx({"playbook": "site.yml", "device_credentials": False}, [_device("r1")])
    result = await AnsiblePlaybookHandler().execute(ctx)

    assert result.metrics["target_devices"] == 1
    assert "no device matched" not in result.summary


@pytest.mark.asyncio
async def test_run_scope_includes_every_role(monkeypatch):
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml", "inventory_scope": "run"}, [_device("r1")])
    )
    inventory = json.loads(state["roots"][INVENTORY_FILE])
    assert set(inventory["all"]["hosts"]) == {"r1", "x9"}
    assert result.success is True


@pytest.mark.asyncio
async def test_run_scope_leaves_out_other_roles_devices_without_credentials(monkeypatch):
    """A device the step does not target, in the inventory only through run
    scope, does not block the play when it has no SSH credentials."""
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    ctx = _ctx({"playbook": "site.yml", "inventory_scope": "run"}, [_device("r1")])
    ctx.target_devices_by_role["monitors"] = [
        _device("broken", site={"id": "s2", "name": "x", "path": "apac/sg"})
    ]
    result = await AnsiblePlaybookHandler().execute(ctx)

    assert result.success is True
    inventory = json.loads(state["roots"][INVENTORY_FILE])
    assert set(inventory["all"]["hosts"]) == {"r1", "x9"}
    groups = inventory["all"]["children"]
    # Groups only the left-out host was in are gone too.
    assert "monitors" not in groups
    assert "site_apac" not in groups
    assert "/hegemony/ansible/inventory/host_vars/broken.json" not in state["roots"]
    [note] = [e for e in result.evidence if e["name"] == "ansible_hosts_left_out_baseline"]
    assert "- broken: access_config.ssh.username_ref is required\n" in note["content_text"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address",
    [
        "-oProxyCommand=id",
        "r1 -oProxyCommand=id",
        "r1;id",
        "{{ lookup('pipe','id') }}",
        # Python takes any text after "%" as an IPv6 zone; with a jump host the
        # address reaches a shell as the ProxyCommand's %h.
        "fe80::1%$(id)",
        "fe80::1%x -oProxyCommand=id",
        "fe80::1%;id",
    ],
)
async def test_a_management_address_that_is_not_a_host_is_refused(monkeypatch, address):
    """ssh reads an address starting with "-" as an option (-oProxyCommand=…):
    a device record may give only a host name or an IP address."""
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml"}, [_device("r1", mgmt_host=address)])
    )

    assert result.success is False
    assert "device r1: its management address" in (result.error or "")
    assert "is not a host name or IP address" in (result.error or "")
    assert state["calls"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("address", "host"),
    [
        ("10.0.0.9", "10.0.0.9"),
        ("fe80::1", "fe80::1"),
        ("fe80::1%eth0.100", "fe80::1%eth0.100"),
        ("r1.example.net.", "r1.example.net."),
        ("core_1", "core_1"),
        (" 10.0.0.9\n", "10.0.0.9"),
    ],
)
async def test_plain_management_addresses_are_accepted(monkeypatch, address, host):
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml"}, [_device("r1", mgmt_host=address)])
    )

    assert result.success is True, result.error
    inventory = json.loads(state["roots"][INVENTORY_FILE])
    assert inventory["all"]["hosts"]["r1"]["ansible_host"] == host


@pytest.mark.parametrize(
    ("value", "plain"),
    [
        ("r1", True),
        ("10.0.0.1", True),
        ("fe80::1%eth0", True),
        ("r1\n", False),
        ("10.0.0.1\n", False),
        ("fe80::1%eth0 x", False),
        ("fe80::1%`id`", False),
        ("-r1", False),
        ("", False),
    ],
)
def test_is_plain_host_takes_names_and_addresses_only(value, plain):
    assert is_plain_host(value) is plain


@pytest.mark.asyncio
async def test_run_scope_leaves_out_other_roles_devices_with_a_bad_address(monkeypatch):
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    ctx = _ctx({"playbook": "site.yml", "inventory_scope": "run"}, [_device("r1")])
    ctx.target_devices_by_role["monitors"] = [_device("m1", mgmt_host="-oProxyCommand=id")]
    result = await AnsiblePlaybookHandler().execute(ctx)

    assert result.success is True, result.error
    inventory = json.loads(state["roots"][INVENTORY_FILE])
    assert "m1" not in inventory["all"]["hosts"]
    [note] = [e for e in result.evidence if e["name"] == "ansible_hosts_left_out_baseline"]
    assert "or with a management address that is not a host name" in note["content_text"]
    assert "- m1: its management address '-oProxyCommand=id'" in note["content_text"]


@pytest.mark.asyncio
async def test_run_scope_still_requires_credentials_for_the_steps_own_targets(monkeypatch):
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    ctx = _ctx({"playbook": "site.yml", "inventory_scope": "run"}, [_device("broken")])
    # Also under a role the step does not target: its own role still decides.
    ctx.target_devices_by_role["monitors"] = [_device("broken")]
    result = await AnsiblePlaybookHandler().execute(ctx)

    assert result.success is False
    assert "device broken: access_config.ssh.username_ref is required" in (result.error or "")
    assert state["calls"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("check_mode", [True, False])
async def test_a_play_without_results_fails_rather_than_report_no_changes(monkeypatch, check_mode):
    """A missing results file (callback not run, file too big to collect) must not
    read as "nothing changed": a check-mode gate would skip its approval."""
    _install_docker(monkeypatch, collected=None, exit_code=0)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml", "check_mode": check_mode}, [_device("r1")])
    )
    assert result.success is False
    assert "Whether any host changed is unknown" in (result.error or "")
    assert result.output["changed"] is None
    assert any(e["name"] == "ansible_results_missing_baseline" for e in result.evidence)


@pytest.mark.asyncio
async def test_a_syntax_check_succeeds_without_play_results(monkeypatch):
    _install_docker(monkeypatch, collected=None, exit_code=0)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml", "syntax_check": True}, [_device("r1")])
    )
    assert result.success is True, result.error
    assert result.summary == "site.yml: syntax OK"
    assert result.output["syntax_check"] is True
    assert result.output["changed"] is False


@pytest.mark.asyncio
async def test_a_failed_syntax_check_fails_the_step(monkeypatch):
    _install_docker(monkeypatch, collected=None, exit_code=4)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml", "syntax_check": True}, [_device("r1")])
    )
    assert result.success is False
    assert result.summary == "site.yml: syntax check failed"


@pytest.mark.asyncio
async def test_galaxy_tokens_are_staged_in_a_file_not_the_container_env(monkeypatch):
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    config = {
        "playbook": "site.yml",
        "requirements_file": "requirements.yml",
        "galaxy_servers": {"hub": "https://hub.example.com/api/galaxy/"},
        "galaxy_tokens": {"hub": "vault://orgs/acme/secrets/ansible/hub-token"},
    }
    result = await AnsiblePlaybookHandler().execute(_ctx(config, [_device("r1")]))
    assert result.success is True, result.error
    galaxy_env = state["roots"]["/hegemony/ansible/galaxy.env"]
    assert galaxy_env == "export ANSIBLE_GALAXY_SERVER_HUB_TOKEN=resolved-hub-token\n"
    create = next(call for call in state["calls"] if call[1] == "create")
    assert not any("resolved-hub-token" in part for part in create)
    assert "ANSIBLE_GALAXY_SERVER_HUB_URL=https://hub.example.com/api/galaxy/" in create


@pytest.mark.asyncio
async def test_results_that_could_not_be_copied_out_say_so(monkeypatch):
    _install_docker(monkeypatch, collected=_results_json({}), exit_code=0, collect_returncode=1)
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))
    assert result.success is False
    assert "could not be copied out of the container (docker cp failed: cp broke)" in (
        result.error or ""
    )
    [note] = [e for e in result.evidence if e["name"] == "ansible_results_missing_baseline"]
    assert "docker cp failed: cp broke" in note["content_text"]


@pytest.mark.asyncio
async def test_the_error_lists_failed_and_unreachable_hosts(monkeypatch):
    recap = {f"f{index}": {"ok": 1, "failures": 1} for index in range(7)}
    recap.update({"u1": {"ok": 0, "unreachable": 1}})
    _install_docker(monkeypatch, collected=_results_json(recap), exit_code=4)
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))
    assert result.error == (
        "ansible-playbook exited with code 4: 7 host(s) failed "
        "(f0, f1, f2, f3, f4, … 2 more); 1 unreachable (u1)"
    )


def test_failure_detail_clips_the_single_failure_message():
    results = parse_results(
        json.dumps(
            {
                "completed": True,
                "hosts": {"r1": {"failures": 1}},
                "tasks": [
                    {"host": "r1", "task": "a", "status": "ignored", "msg": "not this"},
                    {"host": "r1", "task": "b", "status": "failed", "msg": "x\n" * 400},
                ],
            }
        ).encode()
    )
    detail = _failure_detail(results, ["r1"], [])
    assert detail.startswith("1 host(s) failed (r1); task 'b' failed: x x x")
    assert detail.endswith("…")
    assert len(detail.split(": ", 1)[1]) == MAX_ERROR_MESSAGE_CHARS


@pytest.mark.asyncio
async def test_a_failed_play_without_results_reports_changes_as_unknown(monkeypatch):
    _install_docker(monkeypatch, collected=None, exit_code=4)
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))
    assert result.success is False
    assert "exited with code 4" in (result.error or "")
    assert result.output["changed"] is None


@pytest.mark.asyncio
async def test_default_image_pull_failure_says_how_to_get_the_image(monkeypatch):
    _install_docker(monkeypatch, collected=None, exit_code=0, pull_returncode=1)
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))
    assert result.success is False
    error = result.error or ""
    assert f"default execution image {DEFAULT_IMAGE} could not be pulled" in error
    assert "can reach ghcr.io" in error
    assert "images/ansible-runner" in error
    # Docker's own reason is kept.
    assert "manifest unknown" in error


@pytest.mark.asyncio
async def test_own_image_pull_failure_is_reported_as_is(monkeypatch):
    _install_docker(monkeypatch, collected=None, exit_code=0, pull_returncode=1)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml", "image": "registry.example.com/ansible:1"}, [_device("r1")])
    )
    assert result.success is False
    assert (result.error or "").startswith("Docker pull failed")
    assert "default execution image" not in (result.error or "")


@pytest.mark.asyncio
async def test_device_without_credentials_fails_before_docker(monkeypatch):
    state = _install_docker(monkeypatch, collected=None, exit_code=0)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml"}, [_device("broken")])
    )
    assert result.success is False
    assert "device broken" in (result.error or "")
    assert state["calls"] == []


@pytest.mark.asyncio
async def test_device_credentials_can_be_turned_off(monkeypatch):
    state = _install_docker(monkeypatch, collected=_results_json({}), exit_code=0)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml", "device_credentials": False}, [_device("broken")])
    )
    assert result.success is True
    host_vars = json.loads(state["roots"]["/hegemony/ansible/inventory/host_vars/broken.json"])
    assert "ansible_user" not in host_vars


def test_handler_metadata():
    handler = AnsiblePlaybookHandler
    assert handler.handler_id == "ansible.playbook"
    assert handler.container_backed is True
    # Secret fields reach the handler as written (never resolved twice).
    assert handler.raw_config_keys == {
        "secrets",
        "group_secrets",
        "vault_password",
        "vault_ids",
        "galaxy_tokens",
    }
    assert handler.targeting.roles is True and handler.targeting.ips is False


@pytest.mark.parametrize(
    ("raw", "version"),
    [
        (b"ansible-playbook [core 2.19.13]\n  config file = None\n", "2.19.13"),
        (b"ansible-playbook [core 2.20.0rc1]\n", "2.20.0rc1"),
        (b"ansible-playbook [core 2.21.0.dev0] (devel 0123abc) last updated\n", "2.21.0.dev0"),
        # Before ansible-core 2.11.
        (b"ansible-playbook 2.9.27\n  config file = None\n", "2.9.27"),
        # Never a guess: no file, nothing in it, or not the version line.
        (None, ""),
        (b"", ""),
        (b"[WARNING]: something\nansible-playbook [core 2.19.13]\n", ""),
        (b"ansible-playbook [core $(reboot)]\n", ""),
        (b"ansible [core 2.19.13]\n", ""),
    ],
)
def test_the_ansible_version_is_what_ansible_reported_or_empty(raw, version):
    assert parse_version(raw) == version


def test_the_script_records_the_ansible_version_before_anything_can_fail():
    config = AnsiblePlaybookConfig.model_validate(
        {"playbook": "site.yml", "requirements_file": "requirements.yml"}
    )
    line = (
        f"if ! ansible-playbook --version > {VERSION_FILE} 2>/dev/null; "
        f"then rm -f {VERSION_FILE}; fi"
    )
    lines = build_run_script(
        config, has_extra_vars=False, has_secrets=False, vault_files={}
    ).splitlines()
    assert line in lines
    assert lines.index(line) < next(
        i for i, text in enumerate(lines) if text.startswith("ansible-galaxy")
    )
    bounded = build_run_script(
        config, has_extra_vars=False, has_secrets=False, vault_files={}, deadline=1_900_000_000
    )
    assert f"\nif ! bounded ansible-playbook --version > {VERSION_FILE}" in bounded


def test_a_named_ansible_core_series_runs_its_own_tag_of_the_default_image():
    assert execution_image(DEFAULT_IMAGE) == DEFAULT_IMAGE
    assert execution_image("", "default") == DEFAULT_IMAGE
    assert execution_image(None, None) == DEFAULT_IMAGE
    assert execution_image(DEFAULT_IMAGE, "2.21") == f"{DEFAULT_IMAGE}-core2.21"
    # The default series by name too: it stays when the default moves.
    assert execution_image(f" {DEFAULT_IMAGE} ", "2.19") == f"{DEFAULT_IMAGE}-core2.19"
    # A flow saved with an earlier release's default image runs this release's
    # image of the series it names.
    earlier = DEFAULT_IMAGE.rsplit(":", 1)[0] + ":0.48"
    assert earlier != DEFAULT_IMAGE
    assert execution_image(earlier, "2.21") == f"{DEFAULT_IMAGE}-core2.21"
    # Without a named series it stays what the flow says, as before.
    assert execution_image(earlier) == earlier
    # Only the plain X.Y tag is a default: a patch tag or a series tag is a choice.
    assert execution_image(f"{earlier}.1", "2.21") == f"{earlier}.1"
    assert execution_image(f"{earlier}-core2.19", "2.21") == f"{earlier}-core2.19"
    # An image of the author's own is never rewritten.
    assert execution_image("registry.example.com/ee:1", "default") == "registry.example.com/ee:1"

    handler = AnsiblePlaybookHandler()
    assert handler.validate_config({"playbook": "site.yml", "ansible_core_version": "2.21"}) == []
    assert (
        handler.validate_config(
            {"playbook": "site.yml", "ansible_core_version": "2.21", "image": DEFAULT_IMAGE}
        )
        == []
    )
    both = handler.validate_config(
        {
            "playbook": "site.yml",
            "ansible_core_version": "2.21",
            "image": "registry.example.com/ee:1",
        }
    )
    assert both == [
        "set 'image' or 'ansible_core_version', not both: the image decides the version"
    ]
    # A series the image is not published for never reaches a pull.
    unknown = handler.validate_config({"playbook": "site.yml", "ansible_core_version": "2.17"})
    assert len(unknown) == 1 and "ansible_core_version" in unknown[0]


@pytest.mark.asyncio
async def test_a_flow_saved_with_an_earlier_default_image_can_name_a_series(monkeypatch):
    earlier = DEFAULT_IMAGE.rsplit(":", 1)[0] + ":0.48"
    config = {"playbook": "site.yml", "ansible_core_version": "2.21", "image": earlier}
    assert AnsiblePlaybookHandler().validate_config(config) == []
    # A pinned patch tag is the author's own choice, so both together are refused.
    assert AnsiblePlaybookHandler().validate_config({**config, "image": f"{earlier}.1"}) == [
        "set 'image' or 'ansible_core_version', not both: the image decides the version"
    ]

    recap = {"r1": {"ok": 1, "changed": 0, "failures": 0, "unreachable": 0}}
    state = _install_docker(monkeypatch, collected=_results_json(recap), exit_code=0)
    result = await AnsiblePlaybookHandler().execute(_ctx(config, [_device("r1")]))

    assert result.success is True, result.error
    create = next(call for call in state["calls"] if call[1] == "create")
    assert f"{DEFAULT_IMAGE}-core2.21" in create
    assert earlier not in create


@pytest.mark.asyncio
async def test_the_step_pulls_the_image_of_the_series_it_names(monkeypatch):
    recap = {"r1": {"ok": 1, "changed": 0, "failures": 0, "unreachable": 0}}
    state = _install_docker(monkeypatch, collected=_results_json(recap), exit_code=0)
    result = await AnsiblePlaybookHandler().execute(
        _ctx({"playbook": "site.yml", "ansible_core_version": "2.21"}, [_device("r1")])
    )

    assert result.success is True, result.error
    create = next(call for call in state["calls"] if call[1] == "create")
    assert f"{DEFAULT_IMAGE}-core2.21" in create
    assert DEFAULT_IMAGE not in create


@pytest.mark.asyncio
async def test_the_step_reports_the_ansible_version_that_ran(monkeypatch):
    recap = {"r1": {"ok": 1, "changed": 0, "failures": 0, "unreachable": 0}}
    _install_docker(monkeypatch, collected=_results_json(recap), exit_code=0)
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))

    assert result.success is True, result.error
    assert result.output["ansible_version"] == "2.19.13"
    assert result.metrics["ansible_version"] == "2.19.13"


@pytest.mark.asyncio
async def test_a_play_that_never_started_still_names_its_ansible_version(monkeypatch):
    # No results file: the version was written before the play.
    _install_docker(monkeypatch, collected=None, exit_code=4)
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))

    assert result.success is False
    assert result.output["ansible_version"] == "2.19.13"


@pytest.mark.asyncio
async def test_an_image_that_reports_no_version_gives_an_empty_one(monkeypatch):
    recap = {"r1": {"ok": 1, "changed": 0, "failures": 0, "unreachable": 0}}
    _install_docker(monkeypatch, collected=_results_json(recap), exit_code=0, version=None)
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))

    assert result.success is True, result.error
    assert result.output["ansible_version"] == ""


@pytest.mark.asyncio
async def test_the_declared_output_fields_cover_every_key_the_step_outputs(monkeypatch):
    # The editor's variable picker lists output_fields; every key must be there.
    collected = _results_json(
        {"r1": {"ok": 2, "changed": 1, "failures": 0, "unreachable": 0}},
    )
    _install_docker(monkeypatch, collected=collected, exit_code=0)
    result = await AnsiblePlaybookHandler().execute(_ctx({"playbook": "site.yml"}, [_device("r1")]))

    declared = [field.name for field in AnsiblePlaybookHandler.output_fields]
    assert len(declared) == len(set(declared))
    assert set(result.output) <= set(declared)
    # The truncation markers only appear on oversized output; the rest always do.
    always = {name for name in declared if not name.endswith(("_truncated", "_trimmed"))}
    assert set(result.output) == always
    # So do the keys only an oversized output gets.
    names = [f"h{index}" for index in range(MAX_OUTPUT_HOST_NAMES + 1)]
    bounded = _bounded_output(
        {
            "changed_hosts": names,
            "failed_hosts": names,
            "unreachable_hosts": names,
            "hosts": {"h": {"blob": "x" * MAX_OUTPUT_BYTES}},
            "stats": {"blob": "x" * MAX_OUTPUT_BYTES},
        }
    )
    assert set(bounded) <= set(declared)


def test_the_docs_page_names_every_declared_output_field():
    text = load_docs_bundle("hegemony_steps_ansible")["ansible.playbook"]
    for field in AnsiblePlaybookHandler.output_fields:
        assert f"output.{field.name}`" in text, field.name
        assert field.description and field.type, field.name
