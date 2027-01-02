"""Works through the queue of one organization.

A job is scanned in a process of its own with limits, in a folder that is removed
whatever happens.  Only a finished result reaches the store.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from aibom.store.database import StoreError
from aibom.store.jobs import LEASE_SECONDS, Claim, JobQueue, LeaseLost
from aibom.store.results import MAX_RESULT_BYTES
from aibom.store.scan_process import REASONS

_PREFIX = "aibom-job-"
#: For git, which reaches the allowed hosts possibly by a proxy.  No database address.
_ENVIRONMENT = (
    "PATH", "LANG", "LC_ALL", "AIBOM_MAX_CLONE_MB", "AIBOM_MAX_CLONE_FILES",
    "AIBOM_MAX_CLONE_DISK_MB",
)


@dataclass(frozen=True)
class Limits:
    seconds: int = 600
    memory_mb: int = 2048
    file_mb: int = 1024


@contextmanager
def _folder(parent: Path) -> Iterator[Path]:
    """A private folder; locked, so that the next worker knows a forgotten one."""
    import fcntl

    path = Path(tempfile.mkdtemp(prefix=_PREFIX, dir=parent))
    try:
        with (path / "lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def remove_forgotten(parent: Path) -> int:
    """Delete folders of workers that were killed.  Others and links stay."""
    import fcntl

    removed = 0
    for path in parent.glob(f"{_PREFIX}*"):
        with contextlib.suppress(OSError):
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                continue
            # A folder without a lock is one that another worker makes right now.
            if not (path / "lock").exists() and time.time() - info.st_mtime < 60:
                continue
            with (path / "lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                shutil.rmtree(path)
                removed += 1
    return removed


class Worker:
    def __init__(
        self, queue: JobQueue, *, root: Path | None = None, limits: Limits | None = None,
        work_dir: Path | None = None, poll: float = 1.0,
    ) -> None:
        if sys.platform == "win32":
            raise StoreError("a worker needs Linux, for the limits of its scans")
        self._queue = queue
        self._root = root
        self._limits = limits or Limits()
        self._work = work_dir or Path(tempfile.gettempdir())
        self._poll = poll
        self.stop = threading.Event()

    def run(self, *, once: bool = False, report: Callable[[str], None] = lambda _: None) -> int:
        """Work until ``stop`` is set, or with ``once`` until nothing waits."""
        self._queue.check_role()
        remove_forgotten(self._work)
        done = 0
        while not self.stop.is_set():
            claim = self._queue.claim()
            if claim is None:
                if once:
                    break
                self.stop.wait(self._poll * 5)
                continue
            try:
                outcome = self._work_on(claim)
            except LeaseLost:
                outcome = "taken over"
            report(f"{claim.job.job_id} {outcome}")
            done += 1
        return done

    def _work_on(self, claim: Claim) -> str:
        with _folder(self._work) as folder:
            reason = self._scan(claim, folder)
            if reason is None:
                result = folder / "result.json"
                if result.stat().st_size > MAX_RESULT_BYTES:
                    reason = "size_limit"
                else:
                    try:
                        self._queue.finish(claim, result.read_bytes())
                    except LeaseLost:
                        raise
                    except StoreError:
                        reason = "result_refused"
        if reason == "worker_stopped":
            self._queue.give_back(claim)
        elif reason is not None:
            self._queue.fail(claim, reason)
        return self._queue.get(claim.job.job_id).state

    def _scan(self, claim: Claim, folder: Path) -> str | None:
        """Run the process to its end; the reason if there is no result."""
        task = {
            "source": claim.job.source, "ref": claim.job.ref,
            "root": str(self._root) if self._root else "",
            "output": str(folder / "result.json"), "parent": os.getpid(),
            "memory_mb": self._limits.memory_mb, "cpu_seconds": self._limits.seconds,
            "file_mb": self._limits.file_mb,
        }
        environment = {name: os.environ[name] for name in _ENVIRONMENT if name in os.environ}
        process = subprocess.Popen(
            [sys.executable, "-P" if sys.version_info >= (3, 11) else "-s", "-m",
             "aibom.store.scan_process", json.dumps(task)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=folder, start_new_session=True,
            env={**environment, "HOME": str(folder), "TMPDIR": str(folder)},
        )
        deadline = time.monotonic() + self._limits.seconds
        renewed = 0.0
        try:
            while True:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=self._poll)
                    break
                if self.stop.is_set():
                    return "worker_stopped"
                if time.monotonic() > deadline:
                    return "timeout"
                if time.monotonic() - renewed > min(self._poll * 2, LEASE_SECONDS / 4):
                    if self._queue.renew(claim):
                        return "cancelled"
                    renewed = time.monotonic()
        finally:
            # The whole group: git may run below it.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        if process.returncode == 0:
            return None
        if process.returncode in (-signal.SIGXCPU, -signal.SIGKILL):
            return "timeout" if process.returncode == -signal.SIGXCPU else "memory_limit"
        return REASONS.get(process.returncode, "scan_failed")
