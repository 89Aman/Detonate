"""Strict allow-listed command builder for untrusted PR detonation (stdlib-only).

Never constructs shell strings and never executes arbitrary commands. Every
command from TriagePlan.targeted_commands is parsed via shlex, validated
against an explicit template allow-list, and checked for path containment using
Path.is_relative_to().
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_SHELL_META_RE = re.compile(r"[;&|`$><\r\n]")
_ALLOWED_PYTEST_FLAGS = frozenset({
    "-q",
    "-v",
    "-x",
    "--tb=short",
    "--tb=line",
    "--tb=no",
    "--no-header",
    "-s",
})
_MAXFAIL_RE = re.compile(r"^--maxfail=(\d{1,3})$")
_K_EXPR_RE = re.compile(r"^[A-Za-z0-9_ ]{1,64}$")


@dataclass(frozen=True)
class AllowlistedCommand:
    label: str
    argv: list[str]


def _validate_rel_path(token: str, workdir: Path) -> str | None:
    """Validate that a relative file/dir path (with optional pytest ::nodeid) stays inside workdir."""
    if not token or _SHELL_META_RE.search(token):
        return None
    file_part, sep, node_part = token.partition("::")
    if not file_part or file_part.startswith(("/", "\\")) or ".." in Path(file_part).parts:
        return None
    wd_resolved = workdir.resolve()
    try:
        candidate = (wd_resolved / file_part).resolve()
        if not candidate.is_relative_to(wd_resolved):
            return None
    except (OSError, ValueError):
        return None
    if sep and not re.match(r"^[A-Za-z0-9_.:/\[\]-]{1,160}$", node_part):
        return None
    return token


def _parse_pytest_args(tokens: list[str], workdir: Path, python_bin: str) -> list[str] | None:
    argv = [python_bin, "-m", "pytest"]
    has_quiet = False
    has_tb = False
    has_maxfail = False
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in _ALLOWED_PYTEST_FLAGS:
            argv.append(tok)
            if tok == "-q":
                has_quiet = True
            if tok.startswith("--tb="):
                has_tb = True
        elif _MAXFAIL_RE.match(tok):
            argv.append(tok)
            has_maxfail = True
        elif tok == "-k" and idx + 1 < len(tokens) and _K_EXPR_RE.match(tokens[idx + 1]):
            argv.extend(["-k", tokens[idx + 1]])
            idx += 1
        elif not tok.startswith("-"):
            safe_path = _validate_rel_path(tok, workdir)
            if safe_path is None:
                return None
            argv.append(safe_path)
        else:
            # Reject unknown/unsafe pytest flags (e.g. -o, --rootdir, -p, --override-ini)
            return None
        idx += 1

    if not has_quiet:
        argv.insert(3, "-q")
    if not has_tb:
        argv.append("--tb=short")
    if not has_maxfail:
        argv.append("--maxfail=10")
    return argv


def _discover_python_modules(workdir: Path, limit: int = 8) -> list[str]:
    """Discover top-level importable Python modules in workdir."""
    modules: list[str] = []
    for p in sorted(workdir.glob("*.py")):
        if p.name.startswith("test_") or p.name in ("setup.py", "conftest.py", "sitecustomize.py"):
            continue
        stem = p.stem
        if _MODULE_NAME_RE.match(stem) and stem not in modules:
            modules.append(stem)
        if len(modules) >= limit:
            break
    if len(modules) < limit:
        for init_py in sorted(workdir.glob("*/__init__.py")):
            pkg = init_py.parent.name
            if pkg.startswith((".", "_", "test")) or pkg in ("tests", "venv", ".venv"):
                continue
            if _MODULE_NAME_RE.match(pkg) and pkg not in modules:
                modules.append(pkg)
            if len(modules) >= limit:
                break
    return modules


def _build_import_cmd(modules: list[str], python_bin: str) -> AllowlistedCommand | None:
    safe_mods = [m for m in modules if _MODULE_NAME_RE.match(m)][:8]
    if not safe_mods:
        return None
    mods_json = json.dumps(safe_mods)
    code = f"import importlib, json; [importlib.import_module(m) for m in json.loads({mods_json!r})]"
    return AllowlistedCommand(
        label=f"import_changed_modules ({','.join(safe_mods)})",
        argv=[python_bin, "-c", code],
    )


def build_allowlisted_commands(
    plan: dict[str, Any],
    *,
    workdir: Path,
    python_bin: str | None = None,
) -> list[AllowlistedCommand]:
    """Translate TriagePlan.targeted_commands into validated AllowlistedCommand list."""
    py = python_bin or sys.executable
    raw_commands = list(plan.get("targeted_commands") or [])
    built: list[AllowlistedCommand] = []

    for raw in raw_commands:
        if not isinstance(raw, str):
            continue
        cmd_str = raw.strip()
        if not cmd_str or _SHELL_META_RE.search(cmd_str):
            continue

        # Template 1: import_changed_modules or import_changed_modules:mod1,mod2
        if cmd_str == "import_changed_modules" or cmd_str.startswith("import_changed_modules:"):
            if ":" in cmd_str:
                mods = [m.strip() for m in cmd_str.split(":", 1)[1].split(",") if m.strip()]
            else:
                mods = list(plan.get("import_modules") or []) or _discover_python_modules(workdir)
            imp_cmd = _build_import_cmd(mods, py)
            if imp_cmd is not None:
                built.append(imp_cmd)
            continue

        # Template 2: legacy shorthand
        if cmd_str in ("pytest_full", "pytest"):
            built.append(
                AllowlistedCommand(
                    label="pytest -q",
                    argv=[py, "-m", "pytest", "-q", "--tb=short", "--maxfail=10"],
                )
            )
            continue

        try:
            tokens = shlex.split(cmd_str, posix=True)
        except ValueError:
            continue
        if not tokens:
            continue

        head = tokens[0]
        # Template 3: pytest ...
        if head == "pytest":
            argv = _parse_pytest_args(tokens[1:], workdir, py)
            if argv is not None:
                built.append(AllowlistedCommand(label=cmd_str, argv=argv))
            continue

        # Template 4: python / python3 -m pytest|unittest|compileall ...
        if head in ("python", "python3") and len(tokens) >= 3 and tokens[1] == "-m":
            mod = tokens[2]
            rest = tokens[3:]
            if mod == "pytest":
                argv = _parse_pytest_args(rest, workdir, py)
                if argv is not None:
                    built.append(AllowlistedCommand(label=cmd_str, argv=argv))
            elif mod == "unittest":
                safe_rest: list[str] = []
                valid = True
                for tok in rest:
                    if tok in ("discover", "-v", "-q", "-f", "-s", "-p") or _MODULE_NAME_RE.match(tok) or _validate_rel_path(tok, workdir):
                        safe_rest.append(tok)
                    else:
                        valid = False
                        break
                if valid:
                    built.append(AllowlistedCommand(label=cmd_str, argv=[py, "-m", "unittest", *safe_rest]))
            elif mod == "compileall":
                safe_paths = [p for p in rest if not p.startswith("-") and _validate_rel_path(p, workdir)]
                built.append(
                    AllowlistedCommand(
                        label=cmd_str,
                        argv=[py, "-m", "compileall", "-q", *(safe_paths or ["."])],
                    )
                )
            continue

    # Default fallback if no valid allow-listed commands were provided
    if not built:
        has_tests = any(workdir.rglob("test_*.py")) or any(workdir.rglob("*_test.py"))
        if has_tests:
            built.append(
                AllowlistedCommand(
                    label="pytest -q",
                    argv=[py, "-m", "pytest", "-q", "--tb=short", "--maxfail=10"],
                )
            )
        else:
            imp_cmd = _build_import_cmd(_discover_python_modules(workdir), py)
            if imp_cmd is not None:
                built.append(imp_cmd)
            else:
                built.append(
                    AllowlistedCommand(
                        label="python -m compileall -q .",
                        argv=[py, "-m", "compileall", "-q", "."],
                    )
                )

    return built
