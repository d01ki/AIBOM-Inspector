"""One scan in a process of its own, which the worker can stop at any time.

It limits itself before it reads anything, and it knows nothing of the database: the
worker starts it with a new environment and a folder that is removed afterwards.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path

#: Exit codes, and the reason that is kept with the job.
REASONS = {
    20: "source_unavailable",
    21: "source_invalid",
    22: "memory_limit",
    23: "size_limit",
    24: "scan_failed",
}
_CODE = {reason: code for code, reason in REASONS.items()}


def limit(memory_mb: int, cpu_seconds: int, file_mb: int) -> None:
    import resource

    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # an OSError instead of a core dump
    for kind, value, hard in (
        (resource.RLIMIT_AS, memory_mb * 1024 * 1024, 0),
        # SIGXCPU first, which tells this limit from others; SIGKILL after that.
        (resource.RLIMIT_CPU, cpu_seconds, 5),
        (resource.RLIMIT_FSIZE, file_mb * 1024 * 1024, 0),
        (resource.RLIMIT_CORE, 0, 0),
    ):
        resource.setrlimit(kind, (value, value + hard))


def _end_with(parent: int) -> None:
    """A killed worker cannot stop this process, so it watches for that itself."""
    while os.getppid() == parent:
        time.sleep(1)
    os.killpg(0, signal.SIGKILL)


def scan(source: str, ref: str | None, root: str, output: Path) -> str | None:
    """Write the result; returns the reason if there is none."""
    from aibom.agent_security.analyzer import analyze
    from aibom.agent_security.safeio import InputError
    from aibom.server.clone import CloneError, clone_repo, normalize_repo_url
    from aibom.service import ScanResult, run_scan

    def write(folder: Path, result: ScanResult, name: str) -> None:
        document = json.loads(result.inventory.model_dump_json())
        document["findings"] = [item.model_dump(mode="json") for item in result.findings]
        # Without it (an identity manifest that cannot be read) a policy check says so.
        with suppress(InputError):
            agents = analyze(folder, result.inventory, display_target=name)
            document["agent_security"] = agents.model_dump(mode="json")
        output.write_text(json.dumps(document), encoding="utf-8")

    if source.startswith("dir:"):
        base = Path(root).resolve() if root else None
        folder = (base / source[4:]).resolve() if base else None
        if base is None or folder is None or not folder.is_relative_to(base):
            return "source_invalid"
        if not folder.is_dir():
            return "source_invalid"
        write(folder, run_scan(folder), folder.name)
        return None
    try:
        url = normalize_repo_url(source)
    except CloneError:
        return "source_invalid"
    try:
        with clone_repo(url, ref=ref) as checkout:
            write(checkout, run_scan(checkout, display_target=url, ref=ref), url)
    except CloneError as exc:
        return "size_limit" if "too large" in str(exc) else "source_unavailable"
    return None


def main() -> int:
    task = json.loads(sys.argv[1])
    limit(task["memory_mb"], task["cpu_seconds"], task["file_mb"])
    threading.Thread(target=_end_with, args=(task["parent"],), daemon=True).start()
    try:
        reason = scan(task["source"], task["ref"], task["root"], Path(task["output"]))
    except MemoryError:
        reason = "memory_limit"
    except Exception:  # its text could quote the source, so only the code is passed on
        reason = "scan_failed"
    return 0 if reason is None else _CODE[reason]


if __name__ == "__main__":
    # Not sys.exit: threads and destructors of a process over its limits could hang.
    code = main()
    os._exit(code)
