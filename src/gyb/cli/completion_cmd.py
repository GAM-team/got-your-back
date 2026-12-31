"""Click CLI subgroup ``gyb completion`` for Bash, Zsh, Fish, and PowerShell.

IMPORTANT: When adding, renaming, or changing CLI commands or options here (or anywhere
under ``src/gyb/cli/``), you MUST update ``docs/commands.md`` AND sync ``Command-Reference.md``
in the GitHub Wiki.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
from pathlib import Path
from typing import Literal

import click
from click.shell_completion import FishComplete

from gyb.cli.common import common_options, get_global_options
from gyb.config.paths import resolve_config_dir
from gyb.exceptions import ConfigError

ShellName = Literal["bash", "zsh", "fish", "powershell"]
ScopeName = Literal["user", "machine"]

SUPPORTED_SHELLS: tuple[ShellName, ...] = ("bash", "zsh", "fish", "powershell")
_MARKER_START = "# >>> gyb completion >>>"
_MARKER_END = "# <<< gyb completion <<<"
_BLOCK_RE = re.compile(
    r"\n?# >>> gyb completion >>>.*?# <<< gyb completion <<<\n?",
    flags=re.DOTALL,
)

# Bash 3.2+ (macOS /bin/bash), Bash 4.x, Bash 5.x, and Windows Git Bash compatible script.
_BASH_COMPLETION_SCRIPT = """\
_gyb_completion() {
    local IFS=$'\\n'
    local response
    local cmd="${1:-gyb}"

    response=$(env COMP_WORDS="${COMP_WORDS[*]}" \\
        COMP_CWORD=$COMP_CWORD _GYB_COMPLETE=bash_complete "$cmd" 2>/dev/null)

    for completion in $response; do
        IFS=',' read -r type value <<< "$completion"

        if [[ $type == 'dir' ]]; then
            COMPREPLY=()
            if type compopt >/dev/null 2>&1; then
                compopt -o dirnames
            else
                COMPREPLY=( $(compgen -d -- "${COMP_WORDS[COMP_CWORD]}") )
            fi
        elif [[ $type == 'file' ]]; then
            COMPREPLY=()
            if type compopt >/dev/null 2>&1; then
                compopt -o default
            else
                COMPREPLY=( $(compgen -f -- "${COMP_WORDS[COMP_CWORD]}") )
            fi
        elif [[ $type == 'plain' ]]; then
            COMPREPLY+=("$value")
        fi
    done

    return 0
}

_gyb_completion_setup() {
    local major="${BASH_VERSINFO[0]:-0}"
    local minor="${BASH_VERSINFO[1]:-0}"
    if [[ $major -gt 4 ]] || ([[ $major -eq 4 ]] && [[ $minor -ge 4 ]]); then
        complete -o nosort -F _gyb_completion gyb gyb.exe
    else
        complete -F _gyb_completion gyb gyb.exe
    fi
}

_gyb_completion_setup
"""

# Zsh completion script with safe lazy compinit fallback for fresh macOS ~/.zshrc setups.
_ZSH_COMPLETION_SCRIPT = """\
#compdef gyb

_gyb_completion() {
    local -a completions
    local -a completions_with_descriptions
    local -a response
    (( ! $+commands[gyb] )) && return 1

    local raw_out
    raw_out=$(env COMP_WORDS="${words[*]}" \\
        COMP_CWORD=$((CURRENT-1)) _GYB_COMPLETE=zsh_complete gyb 2>/dev/null)
    response=("${(@f)raw_out}")

    for type key descr in ${response}; do
        if [[ "$type" == "plain" ]]; then
            if [[ "$descr" == "_" ]]; then
                completions+=("$key")
            else
                completions_with_descriptions+=("${key}:${descr}")
            fi
        elif [[ "$type" == "dir" ]]; then
            _path_files -/
        elif [[ "$type" == "file" ]]; then
            _path_files -f
        fi
    done

    if [ -n "$completions_with_descriptions" ]; then
        _describe -V unsorted completions_with_descriptions -U
    fi

    if [ -n "$completions" ]; then
        compadd -U -V unsorted -a completions
    fi
}

if [[ ${zsh_eval_context[-1]:-} == loadautofunc ]]; then
    _gyb_completion "$@"
else
    if ! (( $+functions[compdef] )); then
        autoload -Uz compinit && compinit -C
    fi
    compdef _gyb_completion gyb
fi
"""

# PowerShell 5.1+ & PowerShell 7+ native completer supporting both `gyb` and `gyb.exe`.
_POWERSHELL_COMPLETION_SCRIPT = """\
Register-ArgumentCompleter -Native -CommandName @('gyb', 'gyb.exe') -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $prev_complete = $env:_GYB_COMPLETE
    $prev_words = $env:COMP_WORDS
    $prev_cword = $env:COMP_CWORD

    $cmdElem = if ($commandAst.CommandElements.Count -gt 0) {
        $commandAst.CommandElements[0].Value
    } else {
        'gyb'
    }
    if (-not $cmdElem) { $cmdElem = 'gyb' }

    $env:_GYB_COMPLETE = 'powershell_complete'
    $env:COMP_WORDS = $commandAst.ToString()
    if ($wordToComplete) {
        $env:COMP_CWORD = $commandAst.CommandElements.Count - 1
    } else {
        $env:COMP_CWORD = $commandAst.CommandElements.Count
    }

    try {
        $response = & $cmdElem 2>$null
    } catch {
        $response = $null
    } finally {
        $env:_GYB_COMPLETE = $prev_complete
        $env:COMP_WORDS = $prev_words
        $env:COMP_CWORD = $prev_cword
    }

    if (-not $response) { return }

    $prefix = "$wordToComplete*"
    $lines = @($response -split "\\r?\\n")
    for ($i = 0; $i + 2 -lt $lines.Count; $i += 3) {
        $type = $lines[$i].TrimEnd("`r")
        $value = $lines[$i + 1].TrimEnd("`r")
        $descr = $lines[$i + 2].TrimEnd("`r")
        if (-not $type) { continue }

        if ($type -eq 'plain') {
            $tip = if ($descr -and $descr -ne '_') { $descr } else { $value }
            [System.Management.Automation.CompletionResult]::new(
                $value, $value, 'ParameterValue', $tip)
        } elseif ($type -eq 'dir') {
            Get-ChildItem -Directory -Path $prefix -ErrorAction SilentlyContinue |
                ForEach-Object {
                    [System.Management.Automation.CompletionResult]::new(
                        $_.FullName, $_.Name, 'ProviderContainer', $_.FullName)
                }
        } elseif ($type -eq 'file') {
            Get-ChildItem -Path $prefix -ErrorAction SilentlyContinue |
                ForEach-Object {
                    $kind = if ($_.PSIsContainer) { 'ProviderContainer' } else { 'ProviderItem' }
                    [System.Management.Automation.CompletionResult]::new(
                        $_.FullName, $_.Name, $kind, $_.FullName)
                }
        }
    }
}
"""


def normalize_shell_name(shell: str) -> ShellName:
    """Normalize a shell identifier (accepting ``pwsh`` as ``powershell``)."""
    lowered = shell.strip().lower()
    if lowered == "pwsh":
        return "powershell"
    if lowered in ("bash", "zsh", "fish", "powershell"):
        return lowered  # type: ignore[return-value]
    raise ConfigError(
        f"Unsupported shell '{shell}'. Choose from: bash, zsh, fish, powershell."
    )


def render_completion_script(root_cli: click.Command, shell: ShellName) -> str:
    """Render the standalone shell completion script for ``shell``."""
    if shell == "bash":
        return _BASH_COMPLETION_SCRIPT
    if shell == "zsh":
        return _ZSH_COMPLETION_SCRIPT
    if shell == "powershell":
        return _POWERSHELL_COMPLETION_SCRIPT
    comp = FishComplete(root_cli, {}, "gyb", "_GYB_COMPLETE")
    return comp.source()


def _upsert_profile_block(profile_path: Path, inner_line: str) -> None:
    """Insert or replace the ``# >>> gyb completion >>>`` block in ``profile_path``."""
    block = f"{_MARKER_START}\n{inner_line}\n{_MARKER_END}\n"
    profile_path.parent.mkdir(parents=True, exist_ok=True)
    existing = ""
    if profile_path.is_file():
        existing = profile_path.read_text(encoding="utf-8", errors="surrogateescape")
    if _MARKER_START in existing and _MARKER_END in existing:
        updated = _BLOCK_RE.sub("\n" + block, existing)
    else:
        sep = "" if (not existing or existing.endswith("\n")) else "\n"
        lead = "\n" if existing.strip() else ""
        updated = f"{existing}{sep}{lead}{block}"
    if updated != existing:
        profile_path.write_text(updated, encoding="utf-8", errors="surrogateescape")


def _remove_profile_block(profile_path: Path, *, delete_if_empty: bool = False) -> bool:
    """Remove the ``# >>> gyb completion >>>`` block from ``profile_path`` if present."""
    if not profile_path.is_file():
        return False
    existing = profile_path.read_text(encoding="utf-8", errors="surrogateescape")
    if _MARKER_START not in existing:
        return False
    updated = _BLOCK_RE.sub("\n", existing)
    if delete_if_empty and not updated.strip():
        with contextlib.suppress(OSError):
            profile_path.unlink()
        return True
    profile_path.write_text(updated, encoding="utf-8", errors="surrogateescape")
    return True


def _resolve_windows_documents_dir(home: Path) -> Path:
    """Resolve user Documents directory on Windows (honoring OneDrive folder redirection)."""
    if sys.platform == "win32":  # pragma: no cover
        with contextlib.suppress( Exception):
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                raw_val, _ = winreg.QueryValueEx(key, "Personal")
                if isinstance(raw_val, str) and raw_val.strip():
                    expanded = os.path.expandvars(raw_val.strip())
                    return Path(expanded)
    return home / "Documents"


def _windows_machine_profile_paths() -> list[Path]:
    """Return Windows AllUsersAllHosts PowerShell profile paths (PS 5.1 + PS 7 if present)."""
    paths: list[Path] = []
    sys_root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    ps5_dir = Path(sys_root) / "System32" / "WindowsPowerShell" / "v1.0"
    if ps5_dir.is_dir() or sys.platform == "win32":
        paths.append(ps5_dir / "profile.ps1")

    prog_files = os.environ.get("PROGRAMFILES") or r"C:\Program Files"
    ps7_dir = Path(prog_files) / "PowerShell" / "7"
    if ps7_dir.is_dir():
        paths.append(ps7_dir / "profile.ps1")
    return paths


def detect_target_shells(
    *,
    home: Path | None = None,
    platform_name: str | None = None,
) -> list[ShellName]:
    """Auto-detect active/installed user shells to configure."""
    resolved_home = home if home is not None else Path.home()
    plat = platform_name if platform_name is not None else sys.platform

    if plat == "win32":
        shells: list[ShellName] = ["powershell"]
        if os.environ.get("MSYSTEM") or (resolved_home / ".bashrc").is_file():
            shells.append("bash")
        return shells

    detected: list[ShellName] = []
    shell_env = Path(os.environ.get("SHELL", "")).name.lower()
    if shell_env in ("zsh", "bash", "fish"):
        detected.append(shell_env)  # type: ignore[arg-type]
    elif plat == "darwin":
        detected.append("zsh")
    else:
        detected.append("bash")

    if "zsh" not in detected and (resolved_home / ".zshrc").is_file():
        detected.append("zsh")
    if "bash" not in detected and (resolved_home / ".bashrc").is_file():
        detected.append("bash")
    if "fish" not in detected and (resolved_home / ".config" / "fish").is_dir():
        detected.append("fish")
    return detected


def install_shell_completions(
    root_cli: click.Command,
    *,
    shell: str = "auto",
    scope: ScopeName = "user",
    config_dir: Path | None = None,
    install_dir: Path | None = None,
    home: Path | None = None,
) -> list[tuple[ShellName, Path]]:
    """Install completion scripts and guarded profile hooks."""
    resolved_home = home if home is not None else Path.home()
    resolved_cfg = config_dir if config_dir is not None else resolve_config_dir()

    if scope == "machine":
        target_app_dir = (
            install_dir.resolve()
            if install_dir is not None
            else Path(sys.executable).resolve().parent
        )
        target_app_dir.mkdir(parents=True, exist_ok=True)
        script_file = target_app_dir / "gyb-completion.ps1"
        # Preserve existing Authenticode-signed script if already shipped in {app}
        keep_signed = False
        if script_file.is_file():
            existing_ps1 = script_file.read_text(encoding="utf-8", errors="ignore")
            if "# SIG # Begin signature block" in existing_ps1:
                keep_signed = True
        if not keep_signed:
            script_file.write_text(
                render_completion_script(root_cli, "powershell"),
                encoding="utf-8",
            )

        escaped_ps1 = str(script_file).replace("'", "''")
        ps_hook = f"if (Test-Path '{escaped_ps1}') {{ . '{escaped_ps1}' }}"
        installed_machine: list[tuple[ShellName, Path]] = []
        is_test_override = (
            install_dir is not None
            and sys.platform != "win32"
            and bool(os.environ.get("GYB_TEST_MACHINE_PROFILE"))
        )
        profiles = (
            [install_dir / "_machine_profile.ps1"]
            if (is_test_override and install_dir is not None)
            else _windows_machine_profile_paths()
        )
        for prof in profiles:
            _upsert_profile_block(prof, ps_hook)
            installed_machine.append(("powershell", prof))
        return installed_machine

    shells_to_install: list[ShellName] = (
        detect_target_shells(home=resolved_home)
        if shell.strip().lower() == "auto"
        else [normalize_shell_name(shell)]
    )
    comp_dir = resolved_cfg / "completions"
    comp_dir.mkdir(parents=True, exist_ok=True)
    results: list[tuple[ShellName, Path]] = []

    for sh in shells_to_install:
        script_text = render_completion_script(root_cli, sh)
        if sh == "zsh":
            zsh_script = comp_dir / "gyb.zsh"
            zsh_script.write_text(script_text, encoding="utf-8")
            zshrc = resolved_home / ".zshrc"
            quoted = str(zsh_script).replace('"', '\\"')
            _upsert_profile_block(zshrc, f'[ -f "{quoted}" ] && . "{quoted}"')
            results.append(("zsh", zshrc))
        elif sh == "bash":
            bash_script = comp_dir / "gyb.bash"
            bash_script.write_text(script_text, encoding="utf-8")
            # Also populate XDG bash-completion v2 lazy autoload directory
            xdg_data = Path(
                os.environ.get("XDG_DATA_HOME") or (resolved_home / ".local" / "share")
            )
            lazy_bash = xdg_data / "bash-completion" / "completions" / "gyb"
            with contextlib.suppress(OSError):
                lazy_bash.parent.mkdir(parents=True, exist_ok=True)
                lazy_bash.write_text(script_text, encoding="utf-8")

            bashrc = resolved_home / ".bashrc"
            bash_prof = resolved_home / ".bash_profile"
            if not bashrc.is_file() and sys.platform == "darwin" and bash_prof.is_file():
                bashrc = bash_prof
            quoted = str(bash_script).replace('"', '\\"')
            _upsert_profile_block(bashrc, f'[ -f "{quoted}" ] && . "{quoted}"')
            results.append(("bash", bashrc))
        elif sh == "fish":
            xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (resolved_home / ".config"))
            fish_file = xdg_cfg / "fish" / "completions" / "gyb.fish"
            fish_file.parent.mkdir(parents=True, exist_ok=True)
            fish_file.write_text(script_text, encoding="utf-8")
            results.append(("fish", fish_file))
        elif sh == "powershell":
            ps_script = comp_dir / "gyb.ps1"
            ps_script.write_text(script_text, encoding="utf-8")
            escaped = str(ps_script).replace("'", "''")
            hook = f"if (Test-Path '{escaped}') {{ . '{escaped}' }}"
            docs_dir = _resolve_windows_documents_dir(resolved_home)
            ps7_prof = docs_dir / "PowerShell" / "Microsoft.PowerShell_profile.ps1"
            ps5_prof = docs_dir / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1"
            targets: list[Path] = []
            if sys.platform == "win32":
                targets.append(ps5_prof)
                if (docs_dir / "PowerShell").is_dir() or True:
                    targets.append(ps7_prof)
            else:
                # On macOS/Linux pwsh uses ~/.config/powershell/Microsoft.PowerShell_profile.ps1
                xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (resolved_home / ".config"))
                targets.append(xdg_cfg / "powershell" / "Microsoft.PowerShell_profile.ps1")
            for prof in targets:
                _upsert_profile_block(prof, hook)
                results.append(("powershell", prof))

    return results


def uninstall_shell_completions(
    *,
    scope: ScopeName = "user",
    config_dir: Path | None = None,
    home: Path | None = None,
) -> list[Path]:
    """Remove GYB completion profile blocks and generated files."""
    removed: list[Path] = []
    if scope == "machine":
        for prof in _windows_machine_profile_paths():
            if _remove_profile_block(prof, delete_if_empty=True):
                removed.append(prof)
        return removed

    resolved_home = home if home is not None else Path.home()
    resolved_cfg = config_dir if config_dir is not None else resolve_config_dir()
    docs_dir = _resolve_windows_documents_dir(resolved_home)
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (resolved_home / ".config"))
    xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (resolved_home / ".local" / "share"))

    candidate_profiles = (
        resolved_home / ".zshrc",
        resolved_home / ".bashrc",
        resolved_home / ".bash_profile",
        docs_dir / "PowerShell" / "Microsoft.PowerShell_profile.ps1",
        docs_dir / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1",
        xdg_cfg / "powershell" / "Microsoft.PowerShell_profile.ps1",
    )
    for prof in candidate_profiles:
        if _remove_profile_block(prof, delete_if_empty=False):
            removed.append(prof)

    for comp_file in (
        resolved_cfg / "completions" / "gyb.zsh",
        resolved_cfg / "completions" / "gyb.bash",
        resolved_cfg / "completions" / "gyb.ps1",
        xdg_cfg / "fish" / "completions" / "gyb.fish",
        xdg_data / "bash-completion" / "completions" / "gyb",
    ):
        if comp_file.is_file():
            with contextlib.suppress(OSError):
                comp_file.unlink()
                removed.append(comp_file)

    return removed


@click.group(
    "completion",
    help="Generate or install shell tab completion.",
    context_settings={"help_option_names": ["-h", "--help"]},
)
@common_options
def completion_group() -> None:
    """Generate or install shell tab completion for Bash, Zsh, Fish, and PowerShell."""


def _emit_shell_script(ctx: click.Context, shell: ShellName) -> None:
    root_cmd = ctx.find_root().command
    click.echo(render_completion_script(root_cmd, shell), nl=False)


@click.command("bash", help="Print the Bash completion script.")
@common_options
@click.pass_context
def completion_bash_command(ctx: click.Context) -> None:
    """Print the Bash completion script to stdout."""
    _emit_shell_script(ctx, "bash")


@click.command("zsh", help="Print the Zsh completion script.")
@common_options
@click.pass_context
def completion_zsh_command(ctx: click.Context) -> None:
    """Print the Zsh completion script to stdout."""
    _emit_shell_script(ctx, "zsh")


@click.command("fish", help="Print the Fish completion script.")
@common_options
@click.pass_context
def completion_fish_command(ctx: click.Context) -> None:
    """Print the Fish completion script to stdout."""
    _emit_shell_script(ctx, "fish")


@click.command("powershell", help="Print the PowerShell completion script.")
@common_options
@click.pass_context
def completion_powershell_command(ctx: click.Context) -> None:
    """Print the PowerShell completion script to stdout."""
    _emit_shell_script(ctx, "powershell")


@click.command("install", help="Install tab completion into your shell profile.")
@click.option(
    "--shell",
    "shell_name",
    type=click.Choice(["auto", "bash", "zsh", "fish", "powershell", "pwsh"], case_sensitive=False),
    default="auto",
    show_default=True,
    help="Target shell to configure (default: auto-detect).",
)
@click.option(
    "--scope",
    "scope",
    type=click.Choice(["user", "machine"], case_sensitive=False),
    default="user",
    show_default=True,
    help="Profile scope: current user or system-wide machine PowerShell profile.",
)
@click.option(
    "--install-dir",
    "install_dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Installation directory for machine-wide completion script.",
)
@common_options
@click.pass_context
def completion_install_command(
    ctx: click.Context,
    shell_name: str,
    scope: str,
    install_dir: Path | None,
) -> None:
    """Install GYB shell tab completion files and profile hooks."""
    opts = get_global_options(ctx)
    root_cmd = ctx.find_root().command
    norm_scope: ScopeName = "machine" if scope.lower() == "machine" else "user"
    try:
        installed = install_shell_completions(
            root_cmd,
            shell=shell_name,
            scope=norm_scope,
            config_dir=opts.config_dir,
            install_dir=install_dir,
        )
    except OSError as exc:
        raise ConfigError(f"Could not write shell completion files: {exc}") from exc

    if not opts.quiet:
        for sh, target in installed:
            click.echo(f"Enabled {sh} tab completion in {target}")
        if not installed:
            click.echo("No target shell profiles found to update.")


@click.command("uninstall", help="Remove installed GYB tab completion hooks.")
@click.option(
    "--scope",
    "scope",
    type=click.Choice(["user", "machine"], case_sensitive=False),
    default="user",
    show_default=True,
    help="Profile scope to clean up: user or machine.",
)
@common_options
@click.pass_context
def completion_uninstall_command(ctx: click.Context, scope: str) -> None:
    """Remove GYB shell tab completion hooks and script files."""
    opts = get_global_options(ctx)
    norm_scope: ScopeName = "machine" if scope.lower() == "machine" else "user"
    removed = uninstall_shell_completions(scope=norm_scope, config_dir=opts.config_dir)
    if not opts.quiet:
        if removed:
            for item in removed:
                click.echo(f"Removed GYB completion from {item}")
        else:
            click.echo("No GYB completion hooks found.")


completion_group.add_command(completion_bash_command, name="bash")
completion_group.add_command(completion_zsh_command, name="zsh")
completion_group.add_command(completion_fish_command, name="fish")
completion_group.add_command(completion_powershell_command, name="powershell")
completion_group.add_command(completion_install_command, name="install")
completion_group.add_command(completion_uninstall_command, name="uninstall")


__all__ = [
    "SUPPORTED_SHELLS",
    "completion_bash_command",
    "completion_fish_command",
    "completion_group",
    "completion_install_command",
    "completion_powershell_command",
    "completion_uninstall_command",
    "completion_zsh_command",
    "detect_target_shells",
    "install_shell_completions",
    "normalize_shell_name",
    "render_completion_script",
    "uninstall_shell_completions",
]
