"""NetExec install + workspace handling.

NetExec has no per-run workspace flag: the active workspace lives in
``~/.nxc/nxc.conf`` under ``[nxc] workspace``, and each workspace's SQLite DBs
live under ``~/.nxc/workspaces/<name>/``. To scope a run to an engagement we
temporarily point that config key at the engagement workspace, run nxc, then
restore the previous value. This keeps per-engagement hosts/creds/results
isolated and never clobbers the user's chosen default.
"""

from __future__ import annotations

import configparser
import os
import re
import shutil
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

# A workspace name becomes a directory name and a config value. Keep it to a
# conservative charset so it can never traverse paths or inject config syntax.
_WORKSPACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

DEFAULT_PWN3D_LABEL = "Pwn3d!"


class NxcError(RuntimeError):
    pass


def validate_workspace_name(name: str) -> str:
    name = (name or "").strip()
    if not _WORKSPACE_RE.match(name):
        raise NxcError(
            "Invalid engagement/workspace name "
            f"{name!r}: use 1-64 chars of letters, digits, '.', '_' or '-'."
        )
    if name in (".", ".."):
        raise NxcError(f"Invalid engagement/workspace name {name!r}.")
    return name


class NxcEnv:
    """Locates the nxc binary and manages its config/workspaces."""

    def __init__(self, nxc_path: Optional[str] = None,
                 home: Optional[Path] = None) -> None:
        self.home = Path(home) if home else Path(os.path.expanduser("~/.nxc"))
        self.config_path = self.home / "nxc.conf"
        self.workspaces_dir = self.home / "workspaces"
        self._nxc_path = self._resolve_binary(nxc_path)

    # -- binary ------------------------------------------------------------
    @staticmethod
    def _resolve_binary(nxc_path: Optional[str]) -> Optional[str]:
        if nxc_path:
            p = Path(os.path.expanduser(nxc_path))
            if not p.is_file() or not os.access(p, os.X_OK):
                raise NxcError(f"--nxc-path {nxc_path!r} is not an executable file.")
            return str(p)
        for cand in ("nxc", "netexec"):
            found = shutil.which(cand)
            if found:
                return found
        return None

    @property
    def nxc_path(self) -> str:
        if not self._nxc_path:
            raise NxcError(
                "Could not find 'nxc' or 'netexec' on PATH. Install NetExec or "
                "pass --nxc-path /path/to/nxc."
            )
        return self._nxc_path

    @property
    def available(self) -> bool:
        return self._nxc_path is not None

    # -- config ------------------------------------------------------------
    def _read_config(self) -> configparser.ConfigParser:
        # interpolation=None: never treat '%' in a value specially, so we can
        # faithfully round-trip the user's real nxc.conf (which may hold values
        # with '%' in other sections) without corrupting it.
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.optionxform = str  # preserve key case across all sections
        if self.config_path.is_file():
            try:
                cfg.read(self.config_path)
            except configparser.Error as exc:
                raise NxcError(f"Could not parse {self.config_path}: {exc}") from exc
        return cfg

    def pwn3d_label(self) -> str:
        cfg = self._read_config()
        if cfg.has_option("nxc", "pwn3d_label"):
            val = cfg.get("nxc", "pwn3d_label").strip().strip('"').strip("'")
            if val:
                return val
        return DEFAULT_PWN3D_LABEL

    def current_workspace(self) -> str:
        cfg = self._read_config()
        if cfg.has_option("nxc", "workspace"):
            return cfg.get("nxc", "workspace").strip() or "default"
        return "default"

    def list_workspaces(self) -> list[str]:
        if not self.workspaces_dir.is_dir():
            return []
        return sorted(
            p.name for p in self.workspaces_dir.iterdir() if p.is_dir()
        )

    def workspace_exists(self, name: str) -> bool:
        name = validate_workspace_name(name)
        return (self.workspaces_dir / name).is_dir()

    def _write_workspace_value(self, name: str) -> None:
        """Set [nxc] workspace = name, creating the file/section if needed.

        Rewrites only that key; other config is preserved via configparser.
        The file is written with owner-only permissions.
        """
        cfg = self._read_config()
        if not cfg.has_section("nxc"):
            cfg.add_section("nxc")
        cfg.set("nxc", "workspace", name)
        self.home.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.home, 0o700)
        except OSError:
            pass
        fd = os.open(
            self.config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
        )
        try:
            fh = os.fdopen(fd, "w")
        except Exception:
            os.close(fd)
            raise
        with fh:
            cfg.write(fh)
        # Tighten perms in case the file pre-existed with looser modes.
        try:
            os.chmod(self.config_path, 0o600)
        except OSError:
            pass

    def ensure_workspace(self, name: str) -> None:
        """Create the workspace directory if missing.

        nxc initialises the per-protocol DB schema lazily on first use within a
        workspace, so creating the directory is enough to scope a run; the
        first nxc invocation populates the schema. We create it owner-only.
        """
        name = validate_workspace_name(name)
        target = self.workspaces_dir / name
        target.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.workspaces_dir, 0o700)
            os.chmod(target, 0o700)
        except OSError:
            pass

    def wipe_workspace(self, name: str) -> None:
        name = validate_workspace_name(name)
        if name == "default":
            raise NxcError("Refusing to wipe the 'default' workspace.")
        target = (self.workspaces_dir / name).resolve()
        # Defence in depth: the resolved path must stay inside workspaces_dir.
        try:
            target.relative_to(self.workspaces_dir.resolve())
        except ValueError:
            raise NxcError(f"Refusing to wipe path outside workspaces: {target}")
        if not target.is_dir():
            raise NxcError(f"Workspace {name!r} does not exist.")
        shutil.rmtree(target)

    @contextmanager
    def use_workspace(self, name: str) -> Iterator[str]:
        """Temporarily select ``name`` as the active workspace, then restore.

        Yields the workspace name. On exit the previous value is written back,
        so a run never leaves the user's global nxc pointed somewhere new.
        """
        name = validate_workspace_name(name)
        previous = self.current_workspace()
        self.ensure_workspace(name)
        self._write_workspace_value(name)
        try:
            yield name
        finally:
            try:
                self._write_workspace_value(previous)
            except Exception:
                # Best effort restore; never mask the original error.
                pass
