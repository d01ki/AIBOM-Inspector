"""Tests for the clone helper's subprocess handling.

``subprocess.Popen`` is faked so no real git or network is used; we verify the
error mapping, cleanup, the disk watchdog, and that a successful run yields
(then removes) a dir.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from aibom.server import clone as clone_mod
from aibom.server.clone import CloneError, clone_repo

URL = "https://github.com/owner/repo"

# What the fake git does when run: create files, return (returncode, stderr),
# or raise subprocess.TimeoutExpired to look like it is still running.
Behavior = Callable[[list[str], dict[str, Any]], "tuple[int, str]"]


class FakePopen:
    """Just enough of ``subprocess.Popen`` for ``clone._run_git``."""

    instances: list[FakePopen] = []

    def __init__(self, cmd: list[str], behavior: Behavior, **kwargs: Any) -> None:
        self.cmd, self.kwargs, self.behavior = cmd, kwargs, behavior
        self.returncode: int | None = None
        self.killed = False
        FakePopen.instances.append(self)

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        if self.killed:
            return "", ""
        code, stderr = self.behavior(self.cmd, self.kwargs)
        self.returncode = code
        return "", stderr

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


def _install(monkeypatch: Any, behavior: Behavior) -> list[FakePopen]:
    FakePopen.instances = []
    monkeypatch.setattr(
        clone_mod.subprocess,
        "Popen",
        lambda cmd, **kwargs: FakePopen(cmd, behavior, **kwargs),
    )
    return FakePopen.instances


def _make_dest(cmd: list[str], _kwargs: dict[str, Any]) -> tuple[int, str]:
    # git would create the dest; emulate that so the scan target exists.
    Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
    return 0, ""


def test_success_yields_then_cleans_up(monkeypatch: Any) -> None:
    _install(monkeypatch, _make_dest)

    seen: Path | None = None
    with clone_repo(URL) as path:
        seen = path
        assert path.exists()
    assert seen is not None
    assert not seen.exists()  # cleaned up on exit


def test_clone_failure_maps_to_cloneerror(monkeypatch: Any) -> None:
    _install(monkeypatch, lambda cmd, kw: (128, "fatal: repository not found\n"))
    with pytest.raises(CloneError, match="repository not found"), clone_repo(URL):
        pass


def test_timeout_maps_to_cloneerror_and_kills_git(monkeypatch: Any) -> None:
    def still_running(cmd: list[str], _kw: dict[str, Any]) -> tuple[int, str]:
        raise subprocess.TimeoutExpired(cmd, 1)

    procs = _install(monkeypatch, still_running)
    with pytest.raises(CloneError, match="timed out"), clone_repo(URL, timeout=0):
        pass
    assert procs[0].killed


def test_missing_git_maps_to_cloneerror(monkeypatch: Any) -> None:
    def no_git(cmd: list[str], **kwargs: Any) -> None:
        raise FileNotFoundError("git")

    monkeypatch.setattr(clone_mod.subprocess, "Popen", no_git)
    with pytest.raises(CloneError, match="git is not available"), clone_repo(URL):
        pass


def test_invalid_url_rejected_before_subprocess(monkeypatch: Any) -> None:
    procs = _install(monkeypatch, _make_dest)
    with pytest.raises(CloneError), clone_repo("ftp://evil/owner/repo"):
        pass
    assert procs == []  # validation happens before git runs


def test_git_never_materializes_symlinks(monkeypatch: Any) -> None:
    procs = _install(monkeypatch, _make_dest)
    with clone_repo(URL):
        pass
    assert "core.symlinks=false" in procs[0].cmd
    assert "protocol.file.allow=never" in procs[0].cmd


def test_git_env_keeps_os_essentials_but_not_the_rest(monkeypatch: Any) -> None:
    # Without SYSTEMROOT, Winsock cannot initialise on Windows and every clone
    # fails with "getaddrinfo() thread failed to start".
    procs = _install(monkeypatch, _make_dest)
    monkeypatch.setenv("SYSTEMROOT", r"C:\Windows")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/attacker/gitconfig")
    with clone_repo(URL):
        pass
    env = procs[0].kwargs["env"]
    assert env["SYSTEMROOT"] == r"C:\Windows"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert "GIT_CONFIG_GLOBAL" not in env


def test_oversized_checkout_is_rejected(monkeypatch: Any) -> None:
    def five_files(cmd: list[str], kw: dict[str, Any]) -> tuple[int, str]:
        dest = Path(cmd[-1])
        dest.mkdir(parents=True, exist_ok=True)
        for index in range(5):
            (dest / f"f{index}.txt").write_text("x", encoding="utf-8")
        return 0, ""

    _install(monkeypatch, five_files)
    monkeypatch.setenv("AIBOM_MAX_CLONE_FILES", "3")
    with pytest.raises(CloneError, match="too large"), clone_repo(URL):
        pass


def test_git_is_killed_while_it_fills_the_disk(monkeypatch: Any) -> None:
    """The size check after checkout comes too late: watch the disk during git."""
    monkeypatch.setenv("AIBOM_MAX_CLONE_DISK_MB", "1")
    monkeypatch.setattr(clone_mod, "_POLL_SECONDS", 0.0)
    written: list[int] = []

    def growing_pack(cmd: list[str], _kw: dict[str, Any]) -> tuple[int, str]:
        # A download in progress: history piles up under .git, git never ends.
        pack = Path(cmd[-1]) / ".git" / "objects" / "pack"
        pack.mkdir(parents=True, exist_ok=True)
        (pack / f"tmp_pack_{len(written)}").write_bytes(b"\0" * 400_000)
        written.append(1)
        if len(written) > 50:
            pytest.fail("git was never stopped")
        raise subprocess.TimeoutExpired(cmd, 0)

    procs = _install(monkeypatch, growing_pack)
    with pytest.raises(CloneError, match="too large"), clone_repo(URL):
        pass
    assert procs[0].killed
    assert len(written) == 3  # stopped at the first poll past 1 MB, not at the end


def test_disk_watch_leaves_a_normal_clone_alone(monkeypatch: Any) -> None:
    monkeypatch.setenv("AIBOM_MAX_CLONE_DISK_MB", "1")
    monkeypatch.setattr(clone_mod, "_POLL_SECONDS", 0.0)
    polls: list[int] = []

    def small_then_done(cmd: list[str], _kw: dict[str, Any]) -> tuple[int, str]:
        dest = Path(cmd[-1])
        (dest / ".git").mkdir(parents=True, exist_ok=True)
        (dest / ".git" / f"part{len(polls)}").write_bytes(b"\0" * 100_000)
        polls.append(1)
        if len(polls) < 3:
            raise subprocess.TimeoutExpired(cmd, 0)
        return 0, ""

    procs = _install(monkeypatch, small_then_done)
    with clone_repo(URL) as path:
        assert path.exists()
    assert not procs[0].killed


def test_git_history_does_not_count_against_the_checkout_file_limit(
    monkeypatch: Any,
) -> None:
    """``.git`` holds many objects; only checked-out files count as files."""

    def many_objects(cmd: list[str], _kw: dict[str, Any]) -> tuple[int, str]:
        objects = Path(cmd[-1]) / ".git" / "objects"
        objects.mkdir(parents=True, exist_ok=True)
        for index in range(10):
            (objects / f"o{index}").write_text("x", encoding="utf-8")
        (Path(cmd[-1]) / "app.py").write_text("x", encoding="utf-8")
        return 0, ""

    _install(monkeypatch, many_objects)
    monkeypatch.setenv("AIBOM_MAX_CLONE_FILES", "3")
    with clone_repo(URL) as path:
        assert (path / "app.py").exists()


def test_scanner_skips_symlinks_leaving_the_root(tmp_path: Path) -> None:
    from aibom.service import run_scan

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text('MODEL = "gpt-4.1"\n', encoding="utf-8")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    try:
        (root / "link.py").symlink_to(outside / "secret.py")
    except OSError:
        pytest.skip("symlinks are not available on this platform")
    inventory = run_scan(root).inventory
    assert inventory.stats.files_scanned == 1  # app.py only; link.py is not followed
