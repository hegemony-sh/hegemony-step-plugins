# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit tests for shell command composition and probe helpers."""

import base64
import shlex
import shutil
import string
import subprocess

import jinja2
import pytest

from hegemony_steps_probe.dns_check import normalize_answer
from hegemony_steps_probe.http_check import parse_status_spec, status_matches
from hegemony_steps_shell.execute import ShellExecuteHandler, build_command, pwsh_literal
from hegemony_steps_shell.templates import DYNAMIC_SHELL, PWSH_VALUES, WHITESPACE_CONTROL


def test_build_command_default_passthrough():
    assert build_command("uname -a") == "uname -a"


def test_build_command_default_exports_quoted_env():
    composed = build_command("cd /tmp && echo $APP", env={"APP": "a b", "B": "1"})
    assert composed == "export APP='a b' B=1; cd /tmp && echo $APP"


def test_build_command_sh_family_keeps_env_prefix():
    composed = build_command("echo $APP", shell="sh", env={"APP": "a b"})
    assert composed == "env APP='a b' sh -c 'echo $APP'"


ACCEPTED = [
    "uname -a",
    "systemctl restart {{ inputs.service | quote }}",
    "{% if inputs.force %}rm -f /tmp/x{% endif %}",
    "cp {{ inputs.src | quote }} {{ inputs.dst | quote }}",
    "X={{ inputs.v | quote }} env",
    "echo $(printf '%s' {{ inputs.v | quote }})",
    "echo 'plain' {{ inputs.v | quote }} \"also plain\"",
    "cat <<EOF > {{ inputs.path | quote }}\nbody\nEOF",
    "cat <<'EOF'\nbody $x\nEOF\necho {{ inputs.v | quote }}",
    "{% for h in inputs.hosts %}ping -c1 {{ h | quote }}; {% endfor %}",
    "{% raw %}{{ not a template }}{% endraw %}",
]


@pytest.mark.parametrize("command", ACCEPTED)
def test_template_errors_accepts_quoted_unquoted_position_values(command):
    assert ShellExecuteHandler().template_errors({"commands": [command]}) == []


@pytest.mark.parametrize(
    "command",
    [
        "systemctl restart {{ inputs.service }}",
        "echo {{ inputs.msg | quote | upper }}",
        "cp {{ inputs.src | quote }} {{ inputs.dst }}",
        "ping -c1 {{ device.mgmt_host }}",
        # `| quote` inside a Jinja string does not quote the value next to it,
        # and filters bind tighter than `~`.
        'echo {{ "| quote }}" ~ inputs.msg }}',
        'echo {{ inputs.msg ~ "" | quote }}',
        "{{ 'constant' }}",
        # Every branch must be quoted: the filter binds to the else branch only.
        "echo {{ inputs.a if inputs.c else inputs.b | quote }}",
        "{{ inputs.msg | quote(1) }}",
    ],
)
def test_template_errors_refuses_values_not_ending_in_quote(command):
    errors = ShellExecuteHandler().template_errors({"commands": ["uname -a", command]})
    assert len(errors) == 1
    assert errors[0].startswith("commands line 2: a {{ }} value must end with | quote")


@pytest.mark.parametrize(
    "command",
    [
        # Inside quotes a quoted value can close them: "'"; id; #'" runs id.
        'echo "{{ inputs.msg | quote }}"',
        "echo '{{ inputs.msg | quote }}'",
        "echo $'{{ inputs.msg | quote }}'",
        # In a comment or an unquoted here-document a newline or $(...) runs.
        "# note {{ inputs.msg | quote }}",
        "echo hi # {{ inputs.msg | quote }}",
        "cat <<EOF\n{{ inputs.msg | quote }}\nEOF",
        "cat <<{{ inputs.msg | quote }}",
        "echo `cat {{ inputs.path | quote }}`",
        # An escape or a $ in front of the opening quote changes its meaning.
        "echo \\{{ inputs.msg | quote }}",
        "echo ${{ inputs.msg | quote }}",
        # Statements inside quotes, or branches that change the quoting.
        'echo "{% if inputs.a %}y{% endif %}"',
        "{% if inputs.a %}'{% endif %}{{ inputs.msg | quote }}",
        'echo "$(echo ")") {{ inputs.msg | quote }}"',
    ],
)
def test_template_errors_refuses_values_inside_quotes_comments_or_heredocs(command):
    errors = ShellExecuteHandler().template_errors({"commands": [command]})
    assert len(errors) == 1
    assert errors[0].startswith("commands line 1: a {{ }} value and every {% %} statement")


@pytest.mark.parametrize(
    "command",
    [
        '{% filter replace("\'", "") %}{{ inputs.msg | quote }}{% endfilter %}',
        '{% include "other" %}',
        "{% macro m() %}x{% endmacro %}{{ m() | quote }}",
    ],
)
def test_template_errors_refuses_statements_it_cannot_follow(command):
    errors = ShellExecuteHandler().template_errors({"commands": [command]})
    assert len(errors) == 1
    assert "not supported" in errors[0]


def test_template_errors_refuses_a_broken_template_without_quoting_it():
    errors = ShellExecuteHandler().template_errors({"commands": ["echo {{ inputs.x | quote"]})
    assert errors == ["commands line 1: is not a valid template"]


HOSTILE = [
    '"; touch {sentinel}; #',
    "'; touch {sentinel}; '",
    "$(touch {sentinel})",
    "`touch {sentinel}`",
    "a b\nc; touch {sentinel}",
    "trailing \\",
]


def _shells() -> list[str]:
    return [shell for shell in ("sh", "bash") if shutil.which(shell)]


@pytest.mark.parametrize("shell", _shells())
@pytest.mark.parametrize("raw", HOSTILE)
def test_env_values_stay_data_in_a_real_login_shell(tmp_path, shell, raw):
    """The default interpreter's exported env: the exact value, nothing run."""
    sentinel = tmp_path / "pwned"
    value = raw.format(sentinel=sentinel)
    composed = build_command('printf "%s" "$V"; cd / && printf "|%s" "$V"', env={"V": value})
    done = subprocess.run([shell, "-c", composed], capture_output=True, text=True, check=True)
    assert done.stdout == f"{value}|{value}"
    assert not sentinel.exists()


@pytest.mark.parametrize("shell", _shells())
@pytest.mark.parametrize("raw", HOSTILE)
@pytest.mark.parametrize(
    "command",
    [
        "printf '%s' {{ inputs.v | quote }}",
        "X={{ inputs.v | quote }}; printf '%s' \"$X\"",
        "echo $(printf '%s' {{ inputs.v | quote }}) >/dev/null",
    ],
)
def test_accepted_templates_render_values_as_data_in_a_real_shell(tmp_path, shell, raw, command):
    """What the check accepts, rendered as the host does, prints the value and runs nothing."""
    assert ShellExecuteHandler().template_errors({"commands": [command]}) == []
    sentinel = tmp_path / "pwned"
    value = raw.format(sentinel=sentinel)
    # The host's step environment: StrictUndefined, and quote = shlex.quote.
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters["quote"] = lambda item: shlex.quote(str(item))
    rendered = env.from_string(command).render(inputs={"v": value})
    done = subprocess.run([shell, "-c", rendered], capture_output=True, text=True, check=False)
    assert not sentinel.exists()
    if "$(" not in command:
        assert done.stdout == value


@pytest.mark.parametrize(
    "command",
    [
        "echo {{- inputs.msg | quote }}",
        "echo {{ inputs.msg | quote -}}",
        "echo {{- inputs.msg|quote -}} done",
        "{%- if inputs.force %}rm -f /tmp/x{% endif %}",
        "{% if inputs.force -%}rm -f /tmp/x{% endif %}",
        "{#- note #}uname -a",
        "uname -a{# note -#}",
        "{%- raw %}x{% endraw %}",
    ],
)
def test_template_errors_refuses_whitespace_control(command):
    errors = ShellExecuteHandler().template_errors({"commands": [command]})
    assert errors == [f"commands line 1: {WHITESPACE_CONTROL}"]


def test_whitespace_control_cannot_join_two_checked_lines(tmp_path):
    """The host renders all lines as one template: '{{-' would remove the line break,
    so a value would land inside the quotes the line before opened."""
    commands = ['echo "hello', '{{- inputs.v | quote }}"']
    assert ShellExecuteHandler().template_errors({"commands": commands}) == [
        f"commands line 2: {WHITESPACE_CONTROL}"
    ]
    # What the check now refuses: rendered as the host does, the two lines join.
    env = jinja2.Environment()
    env.filters["quote"] = lambda item: shlex.quote(str(item))
    rendered = env.from_string("\n".join(commands)).render(inputs={"v": "$(touch x)"})
    assert "\n" not in rendered


def test_whitespace_control_markers_in_plain_text_are_not_tags():
    for command in ["awk '{print $1-}}'", "echo a-}} b", "{% raw %}{{- x -}}{% endraw %}"]:
        assert ShellExecuteHandler().template_errors({"commands": [command]}) == []


def test_template_errors_ignores_non_list_commands():
    assert ShellExecuteHandler().template_errors({"commands": "echo {{ x }}"}) == []
    assert ShellExecuteHandler().template_errors({}) == []


def test_env_names_must_be_identifiers():
    """A name is written into the command line as is (export NAME=...), so it must
    be a plain identifier; the value is the quoted part."""
    errors = ShellExecuteHandler().validate_config(
        {"commands": ["true"], "env": {"OK_1": "a", "A;touch x": "b", "1X": "c", "": "d"}}
    )
    assert len(errors) == 1
    assert "'A;touch x'" in errors[0] and "'1X'" in errors[0] and "''" in errors[0]
    assert "OK_1" not in errors[0]
    assert ShellExecuteHandler().validate_config({"commands": ["true"], "env": {"_A": "x"}}) == []


def test_build_command_bash_wraps_and_quotes():
    composed = build_command("echo 'x y'", shell="bash")
    assert composed == "bash -c 'echo '\"'\"'x y'\"'\"''"


def test_build_command_pwsh_wraps():
    composed = build_command("Get-Service nginx", shell="pwsh")
    assert composed == "pwsh -NoProfile -Command 'Get-Service nginx'"


def test_build_command_pwsh_sets_env_as_powershell_literals():
    composed = build_command("Write-Output $env:A", shell="pwsh", env={"A": "x’; y", "B": "1"})
    assert composed == (
        "pwsh -NoProfile -Command "
        + shlex.quote("$env:A = 'x’’; y'; $env:B = '1'; Write-Output $env:A")
    )


@pytest.mark.parametrize(
    ("value", "literal"),
    [
        ("plain", "'plain'"),
        ("it's", "'it''s'"),
        ("‘smart’ ‚low‛", "'‘‘smart’’ ‚‚low‛‛'"),
        ('$(Get-Date) `n "x"', "'$(Get-Date) `n \"x\"'"),
    ],
)
def test_pwsh_literal_doubles_every_single_quote_powershell_reads(value, literal):
    assert pwsh_literal(value) == literal


PWSH_HOSTILE = [
    "x’; Write-Output PWNED; ’",
    "x‘; Write-Output PWNED; ‘",
    "x'; Write-Output PWNED; '",
    "$(Write-Output PWNED)",
    'a"b`n@HOME, c',
    "line1\nline2",
]


@pytest.mark.skipif(shutil.which("pwsh") is None or shutil.which("sh") is None, reason="needs pwsh")
@pytest.mark.parametrize("value", PWSH_HOSTILE)
def test_pwsh_env_values_stay_data_in_real_powershell(value):
    """Run the composed line as a POSIX login shell would: the value comes back exactly."""
    composed = build_command("[Console]::Out.Write($env:V)", shell="pwsh", env={"V": value})
    done = subprocess.run(["sh", "-c", composed], capture_output=True, text=True, check=True)
    assert done.stdout == value
    assert "PWNED" not in done.stdout.replace(value, "")


@pytest.mark.parametrize(
    "command",
    [
        "Write-Output {{ inputs.v | quote }}",
        "Restart-Service {{ inputs.name }}",
        "{% for h in inputs.hosts %}Test-Connection {{ h | quote }}; {% endfor %}",
        "Write-Output {{ inputs.v",
    ],
)
def test_pwsh_lines_take_no_template_values(command):
    errors = ShellExecuteHandler().template_errors({"commands": [command], "shell": "pwsh"})
    assert errors == [f"commands line 1: {PWSH_VALUES}"]


def test_pwsh_lines_without_values_pass():
    handler = ShellExecuteHandler()
    for command in ["Get-Service nginx", "{% if inputs.force %}Stop-Service x{% endif %}"]:
        assert handler.template_errors({"commands": [command], "shell": "pwsh"}) == []


@pytest.mark.parametrize("shell", ["{{ inputs.interpreter }}", "{% if x %}pwsh{% endif %}", 7])
def test_a_line_with_values_needs_an_interpreter_written_out(shell):
    """The check sees the setting before it renders: a template could pick pwsh."""
    handler = ShellExecuteHandler()
    config = {"commands": ["Write-Output {{ inputs.value | quote }}"], "shell": shell}

    assert handler.template_errors(config) == [f"commands line 1: {DYNAMIC_SHELL}"]


@pytest.mark.parametrize("shell", ["default", "sh", "bash", None])
def test_a_posix_interpreter_written_out_takes_quoted_values(shell):
    config = {"commands": ["echo {{ inputs.value | quote }}"], "shell": shell}

    assert ShellExecuteHandler().template_errors(config) == []


def test_a_templated_interpreter_is_fine_for_lines_without_values():
    config = {"commands": ["Get-Service nginx"], "shell": "{{ inputs.interpreter }}"}

    assert ShellExecuteHandler().template_errors(config) == []


def _decoded(line: str, program: str) -> str:
    """The script inside a ``<program> ... -EncodedCommand <base64>`` line."""
    prefix = f"{program} -NoProfile -NonInteractive -EncodedCommand "
    assert line.startswith(prefix)
    return base64.b64decode(line[len(prefix) :]).decode("utf-16-le")


def test_build_command_powershell_encodes_the_command_and_its_env():
    composed = build_command("Write-Output $env:A", shell="powershell", env={"A": "x’; y & z"})
    # Nothing cmd.exe (or a POSIX shell) would read as syntax is on the line.
    assert set(composed.split()[-1]) <= set(string.ascii_letters + string.digits + "+/=")
    assert _decoded(composed, "powershell") == "$env:A = 'x’’; y & z'; Write-Output $env:A"


def test_build_command_pwsh_on_windows_is_encoded_too():
    composed = build_command("Get-Service x", shell="pwsh", env={"A": "1"}, windows=True)
    assert _decoded(composed, "pwsh") == "$env:A = '1'; Get-Service x"


def test_build_command_on_windows_runs_a_default_line_as_is():
    assert build_command("dir C:\\ & ver", windows=True) == "dir C:\\ & ver"


@pytest.mark.parametrize(
    ("shell", "env", "message"),
    [
        ("sh", {}, "Windows, which has no sh"),
        ("bash", {}, "Windows, which has no bash"),
        ("default", {"A": "1"}, "cannot take Environment Variables safely"),
    ],
)
def test_build_command_on_windows_refuses_what_cmd_cannot_run(shell, env, message):
    with pytest.raises(ValueError, match=message):
        build_command("echo x", shell=shell, env=env, windows=True)


def test_build_command_refuses_a_powershell_line_too_long_for_windows():
    with pytest.raises(ValueError, match="too long for a Windows command line"):
        build_command("Write-Output " + "x" * 4000, shell="powershell")


def test_powershell_lines_take_no_template_values():
    config = {"commands": ["Write-Output {{ inputs.v | quote }}"], "shell": "powershell"}
    assert ShellExecuteHandler().template_errors(config) == [f"commands line 1: {PWSH_VALUES}"]


@pytest.mark.skipif(shutil.which("pwsh") is None or shutil.which("sh") is None, reason="needs pwsh")
@pytest.mark.parametrize("value", PWSH_HOSTILE)
def test_encoded_env_values_stay_data_in_real_powershell(value):
    """The encoded line, run by a shell, gives the value back exactly."""
    composed = build_command(
        "[Console]::Out.Write($env:V)", shell="pwsh", env={"V": value}, windows=True
    )
    done = subprocess.run(["sh", "-c", composed], capture_output=True, text=True, check=True)
    assert done.stdout == value


def test_build_command_rejects_unknown_shell():
    with pytest.raises(ValueError, match="unsupported"):
        build_command("ls", shell="zsh")


def test_parse_status_spec_ranges_and_codes():
    ranges = parse_status_spec("200-299,301,404")
    assert status_matches(204, ranges)
    assert status_matches(301, ranges)
    assert status_matches(404, ranges)
    assert not status_matches(500, ranges)


@pytest.mark.parametrize("bad", ["", "abc", "700", "300-200"])
def test_parse_status_spec_rejects_bad_entries(bad):
    with pytest.raises(ValueError):
        parse_status_spec(bad)


def test_normalize_answer():
    assert normalize_answer('"MX.Example.COM."') == "mx.example.com"
