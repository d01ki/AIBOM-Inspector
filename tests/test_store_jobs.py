"""Scans by a worker: states, retries, cancelling, limits, and how long results stay."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.cli import app
from aibom.store import database, jobs, scan_process, worker
from aibom.store.database import NotFound, StoreError, connect, migrate, set_retention
from aibom.store.jobs import JobQueue, LeaseLost
from aibom.store.results import OrgStore
from aibom.store.worker import Limits, Worker, remove_forgotten
from tests.store_fixtures import STEPS, Site

_POPEN = subprocess.Popen


@contextmanager
def _open(site: Site, login: str = "alice", org: str = "acme") -> Iterator[JobQueue]:
    with connect(site.address(login)) as db:
        yield JobQueue(OrgStore(db, org))


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """What the worker may read: a good application and a broken one."""
    for name, text in (
        ("good", 'from openai import OpenAI\nc = OpenAI()\nc.responses.create(model="gpt-4o")\n'),
        ("broken", "def (\n"),
    ):
        (tmp_path / "root" / name).mkdir(parents=True)
        (tmp_path / "root" / name / "main.py").write_text(text, encoding="utf-8")
    (tmp_path / "work").mkdir()
    return tmp_path / "root"


def _worker(queue: JobQueue, root: Path, **options: Any) -> Worker:
    return Worker(queue, root=root, work_dir=root.parent / "work", poll=0.05, **options)


def _hang(monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    """Run ``code`` in the place of the scan, in the same kind of process."""

    def start(command: list[str], **options: Any) -> Any:
        task = command[-1]
        prelude = (
            "import json,sys,threading,time,subprocess\n"
            "from aibom.store import scan_process as s\n"
            "t=json.loads(sys.argv[1]); s.limit(t['memory_mb'],t['cpu_seconds'],t['file_mb'])\n"
            "threading.Thread(target=s._end_with,args=(t['parent'],),daemon=True).start()\n"
        )
        return _POPEN([sys.executable, "-c", prelude + code, task], **options)

    monkeypatch.setattr(worker.subprocess, "Popen", start)


def _until(check: Callable[[], Any], seconds: float = 15) -> Any:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if found := check():
            return found
        time.sleep(0.05)
    raise AssertionError("it did not happen in time")


def _left(root: Path) -> list[str]:
    return [path.name for path in (root.parent / "work").iterdir()]


# -- the normal way ----------------------------------------------------------------------


def test_a_job_becomes_a_run(site: Site, root: Path) -> None:
    with _open(site) as queue:
        job = queue.submit("shop", "dir:good", create=True)
        assert (job.state, job.attempts, job.run_id) == ("queued", 0, None)
        assert queue.submit("shop", "dir:good").job_id == job.job_id  # waits already
        assert _worker(queue, root).run(once=True) == 1
        done = queue.get(job.job_id)
        assert (done.state, done.attempts, done.reason) == ("succeeded", 1, None)
        document = queue._store.restore("shop", str(done.run_id))
        assert [e["name"] for e in document["entities"] if e["type"] == "model"] == ["gpt-4o"]
        assert document["findings"] is not None
        assert queue.submit("shop", "dir:good").job_id != job.job_id  # a new scan
        assert str(root) not in json.dumps(document)
    assert _left(root) == []


@pytest.mark.parametrize("manifest", [None, "agents: [\n"])
def test_a_job_keeps_what_agents_may_do(
    site: Site, root: Path, manifest: str | None
) -> None:
    source = Path("examples/capability-drift/candidate/app/agent.py")
    (root / "good" / "agent.py").write_text(source.read_text("utf-8"), encoding="utf-8")
    if manifest:
        (root / "good" / "aibom-identity.yaml").write_text(manifest, encoding="utf-8")
    with _open(site) as queue:
        job = queue.submit("shop", "dir:good", create=True)
        _worker(queue, root).run(once=True)
        done = queue.get(job.job_id)
        assert done.state == "succeeded"
        document = queue._store.restore("shop", str(done.run_id))
        assert str(root) not in json.dumps(document)
        if manifest:  # the scan is kept, and a policy check says what is missing
            assert "agent_security" not in document
        else:
            assert "s3:PutObject" in json.dumps(document["agent_security"])


def test_failure_and_part_do_not_take_the_place_of_a_good_result(
    site: Site, root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _open(site) as queue:
        for source in ("dir:good", "dir:broken", "dir:missing"):
            queue.submit("shop", source, create=True)
            _worker(queue, root).run(once=True)
        states = {job.source: job for job in queue.list("shop")}
        assert [states[f"dir:{n}"].state for n in ("good", "broken", "missing")] == [
            "succeeded", "incomplete", "failed"]
        assert states["dir:missing"].reason == "source_invalid"
        assert states["dir:missing"].run_id is None
        assert len(queue._store.history("shop")) == 2
    monkeypatch.setenv("AIBOM_DATABASE_URL", site.address("alice"))
    out = tmp_path / "latest.json"
    at = ["store", "export", "--org", "acme", "--project", "shop", "-o", str(out)]
    done = CliRunner().invoke(app, [*at, "--latest"])
    assert done.exit_code == 0 and states["dir:good"].run_id in " ".join(done.output.split())
    newest = CliRunner().invoke(app, [*at, "--at", "2999-01-01T00:00:00Z"])
    assert "not analyzed" in newest.output


# -- retries -----------------------------------------------------------------------------


def _due(site: Site) -> None:
    with connect(site.address("admin")) as db:
        db.execute("UPDATE aibom.jobs SET not_before = now()")


def test_what_can_pass_is_tried_again_and_the_rest_is_not(
    site: Site, root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _open(site) as queue:
        _hang(monkeypatch, "sys.exit(20)")
        job = queue.submit("shop", "https://github.com/o/r", create=True, max_attempts=2)
        working = _worker(queue, root)
        assert working.run(once=True) == 1  # the second attempt is not due yet
        waiting = queue.get(job.job_id)
        assert (waiting.state, waiting.reason) == ("queued", "source_unavailable")
        _due(site)
        working.run(once=True)
        ended = queue.get(job.job_id)
        assert (ended.state, ended.attempts) == ("failed", 2)
        for code, reason in ((24, "scan_failed"), (22, "memory_limit"), (1, "scan_failed")):
            _hang(monkeypatch, f"sys.exit({code})")
            job = queue.submit("shop", "dir:good")
            working.run(once=True)
            assert (queue.get(job.job_id).state, queue.get(job.job_id).reason) == (
                "failed", reason)
        assert queue._store.history("shop") == []


def test_a_silent_worker_loses_the_job_and_cannot_store_anymore(
    site: Site, root: Path, results: list[str]
) -> None:
    with _open(site) as first, _open(site) as second:
        job = first.submit("shop", "dir:good", create=True)
        old = first.claim()
        assert old is not None and second.claim() is None
        with connect(site.address("admin")) as db:
            db.execute("UPDATE aibom.jobs SET lease_until = now() - interval '1 second'")
        assert second.claim() is None  # back in the queue, with a pause
        assert second.get(job.job_id).reason == "worker_lost"
        _due(site)
        new = second.claim()
        assert new is not None and new.job.attempts == 2
        for late in (lambda: first.finish(old, results[0].encode()),
                     lambda: first.renew(old), lambda: first.fail(old, "timeout")):
            with pytest.raises(LeaseLost):
                late()
        assert second._store.history("shop") == []
        second.finish(new, results[0].encode())
        assert second.get(job.job_id).state == "succeeded"


def test_two_workers_share_the_queue(site: Site, root: Path) -> None:
    with _open(site) as queue:
        for number in range(6):
            queue.submit("shop", "dir:good", environment=f"e{number}", create=True)
    counts: list[int] = []

    def work() -> None:
        with _open(site) as mine:
            counts.append(_worker(mine, root).run(once=True))

    threads = [threading.Thread(target=work) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    with _open(site) as queue:
        assert sum(counts) == 6
        assert {(job.state, job.attempts) for job in queue.list()} == {("succeeded", 1)}


# -- interruption ------------------------------------------------------------------------

_BUSY = (
    "open(t['output'] + '.part', 'w').write('x')\n"
    "c = subprocess.Popen(['sleep', '321.5'])\n"
    "open(t['output'] + '.child', 'w').write(str(c.pid))\n"
    "time.sleep(60)\n"
)


def _child(root: Path) -> int:
    """The process below the scan, as git would be."""
    def read() -> str:
        found = list((root.parent / "work").glob("*/result.json.child"))
        return found[0].read_text(encoding="utf-8") if found else ""
    return int(_until(read))


def _gone(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError:
        return True


@pytest.mark.parametrize("how", ["cancel", "stop", "timeout"])
def test_an_interrupted_job_leaves_nothing(
    site: Site, root: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    _hang(monkeypatch, _BUSY)
    with _open(site) as queue, _open(site) as other:
        job = queue.submit("shop", "dir:good", create=True, max_attempts=1)
        working = _worker(queue, root, limits=Limits(seconds=2 if how == "timeout" else 60))
        thread = threading.Thread(target=working.run, kwargs={"once": True})
        thread.start()
        pid = _child(root)
        if how == "cancel":
            assert other.cancel(job.job_id).state == "running"
        elif how == "stop":
            working.stop.set()
        thread.join(20)
        assert not thread.is_alive()
        ended = other.get(job.job_id)
        assert (ended.state, ended.reason, ended.attempts) == {
            "cancel": ("cancelled", None, 1),
            "stop": ("queued", "worker_stopped", 0),
            "timeout": ("failed", "timeout", 1),
        }[how]
        assert other._store.history("shop") == []
    assert _left(root) == []
    _until(lambda: _gone(pid))


def test_a_waiting_job_is_cancelled_at_once(site: Site, root: Path) -> None:
    with _open(site) as queue:
        job = queue.submit("shop", "dir:good", create=True)
        assert queue.cancel(job.job_id).state == "cancelled"
        assert _worker(queue, root).run(once=True) == 0
        assert queue.cancel(job.job_id).state == "cancelled"


def test_a_killed_worker(site: Site, root: Path) -> None:
    """Its scan ends by itself, and the next worker removes its folder."""
    code = (
        "import sys, pathlib, pytest\n"
        "from aibom.store.database import connect\n"
        "from aibom.store.jobs import JobQueue\n"
        "from aibom.store.results import OrgStore\n"
        "from tests import test_store_jobs as t\n"
        "t._hang(pytest.MonkeyPatch(), t._BUSY)\n"
        "with connect(sys.argv[1]) as db:\n"
        "    t._worker(JobQueue(OrgStore(db, 'acme')), pathlib.Path(sys.argv[2])).run()\n"
    )
    with _open(site) as queue:
        queue.submit("shop", "dir:good", create=True)
    process = subprocess.Popen(
        [sys.executable, "-c", code, site.address("alice"), str(root)],
        cwd=Path(__file__).parents[1],
    )
    pid = _child(root)
    process.send_signal(signal.SIGKILL)
    process.wait()
    _until(lambda: _gone(pid))
    work = root.parent / "work"
    assert len(_left(root)) == 1
    (work / "aibom-job-link").symlink_to(root)
    (work / "other").mkdir()
    with worker._folder(work) as active:
        assert remove_forgotten(work) == 1
        assert sorted(_left(root)) == sorted([active.name, "aibom-job-link", "other"])
    assert (root / "good" / "main.py").exists()


# -- limits and isolation ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "limits", "reason"),
    [
        ("try:\n    x = bytearray(2 * 1024**3)\nexcept MemoryError:\n    sys.exit(22)\n",
         Limits(memory_mb=512), "memory_limit"),
        ("while True: pass", Limits(seconds=1), "timeout"),
        ("try:\n    open(t['output'], 'wb').write(b'x' * 3 * 1024**2)\n"
         "except OSError:\n    sys.exit(23)\n", Limits(file_mb=1), "size_limit"),
    ],
)
def test_limits(
    site: Site, root: Path, monkeypatch: pytest.MonkeyPatch, code: str, limits: Limits,
    reason: str,
) -> None:
    _hang(monkeypatch, code)
    with _open(site) as queue:
        job = queue.submit("shop", "dir:good", create=True, max_attempts=1)
        _worker(queue, root, limits=limits).run(once=True)
        assert (queue.get(job.job_id).state, queue.get(job.job_id).reason) == ("failed", reason)
    assert _left(root) == []


def test_the_scan_does_not_get_the_database_or_secrets(
    site: Site, root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIBOM_DATABASE_URL", "secret-address")
    monkeypatch.setenv("SOME_TOKEN", "secret-token")
    seen: dict[str, Any] = {}
    real = subprocess.Popen

    def start(command: list[str], **options: Any) -> Any:
        seen.update(options["env"], command=" ".join(command))
        return real(command, **options)

    monkeypatch.setattr(worker.subprocess, "Popen", start)
    with _open(site) as queue:
        queue.submit("shop", "dir:good", create=True)
        _worker(queue, root).run(once=True)
    assert "secret" not in json.dumps(seen) and seen["HOME"].startswith(str(root.parent / "work"))


def test_a_folder_outside_is_not_read(root: Path) -> None:
    (root / "way-out").symlink_to(root.parent)
    out = root.parent / "out.json"
    for source in ("dir:way-out", "dir:../work", "dir:good/../../work", "dir:none"):
        assert scan_process.scan(source, None, str(root), out) == "source_invalid"
    assert scan_process.scan("dir:good", None, "", out) == "source_invalid"
    assert not out.exists()


def test_only_known_sources(site: Site) -> None:
    with _open(site) as queue:
        for source in ("/etc", "dir:/etc", "dir:..", "dir:a/../b", "dir:", "file:///etc",
                       "http://github.com/o/r", "https://169.254.169.254/o/r",
                       "https://u:hunter2@github.com/o/r", "dir:a\n"):
            with pytest.raises(StoreError) as error:
                queue.submit("shop", source, create=True)
            assert "hunter2" not in str(error.value)
        with pytest.raises(StoreError, match="invalid git ref"):
            queue.submit("shop", "https://github.com/o/r", ref="--upload-pack=x", create=True)
        with pytest.raises(StoreError, match="no ref"):
            queue.submit("shop", "dir:good", ref="main", create=True)
        with pytest.raises(NotFound):
            queue.submit("typo", "dir:good")
        assert queue.list() == []


def test_jobs_of_another_organization(site: Site, root: Path) -> None:
    with _open(site) as acme, _open(site, "bob", "globex") as globex:
        job = acme.submit("shop", "dir:good", create=True)
        assert globex.list() == [] and globex.claim() is None
        for call in (globex.get, globex.cancel):
            with pytest.raises(NotFound):
                call(job.job_id)
        assert acme.get(job.job_id).state == "queued"


# -- how long results are kept -----------------------------------------------------------


def _age(site: Site, days: int) -> None:
    with connect(site.address("admin")) as db:
        db.execute(
            "UPDATE aibom.runs SET received_at = now() - make_interval(days => %s)", (days,)
        )


def _count(site: Site, table: str) -> int:
    with connect(site.address("admin")) as db:
        return int(db.execute(f"SELECT count(*) FROM aibom.{table}").fetchone()[0])


@pytest.mark.parametrize("owner_login", ["owner", "admin"])
def test_old_runs_go_and_the_latest_complete_one_stays(
    site: Site, root: Path, results: list[str], owner_login: str
) -> None:
    with connect(site.address("admin")) as db:  # a superuser is above row-level security
        db.execute(f"ALTER FUNCTION aibom.prune() OWNER TO {owner_login}")
    with _open(site) as queue, _open(site, "bob", "globex") as globex, \
            connect(site.address("owner")) as owner:
        store = queue._store
        for text in results:
            store.push("shop", text, create=True)
            globex._store.push("shop", text, create=True)
        queue.submit("shop", "dir:broken")
        _worker(queue, root).run(once=True)  # the newest run, but incomplete
        _age(site, 40)
        assert store.prune() == 0  # no period, nothing is removed
        set_retention(owner, "acme", 60)
        assert store.prune() == 0
        set_retention(owner, "acme", 30)
        kept = json.loads(results[2])["metadata"]["run_id"]
        assert store.prune() == 3
        assert [run.run_id for run in store.history("shop")] == [kept]
        assert store.restore("shop", kept) == json.loads(results[2])
        assert len(globex._store.history("shop")) == 3
        assert globex._store.restore("shop", kept) == json.loads(results[2])
        # What nothing refers to is gone, and the same result can come again.
        assert _count(site, "snapshots") == 3
        assert store.push("shop", results[0]).composition == "new"
        with pytest.raises(StoreError):
            set_retention(owner, "acme", 0)
        with pytest.raises(NotFound):
            set_retention(owner, "initech", 5)


def test_a_login_cannot_set_the_period(site: Site) -> None:
    with connect(site.address("alice")) as db:
        with pytest.raises(StoreError, match="needs the role admin"):
            set_retention(db, "acme", 1)
        with OrgStore(db, "acme").transaction():
            tried = db.execute("UPDATE aibom.organizations SET retention_days = 1")
            assert tried.rowcount == 0


def test_members_from_before_get_the_new_rights(admin: str, monkeypatch: Any) -> None:
    with connect(admin) as db:
        db.execute("CREATE DATABASE upgraded OWNER owner")
    site = Site(admin, "upgraded")
    steps = database.migrations()
    rights = (database._APPEND, database._grant_tables)
    with connect(site.address("owner")) as db:
        monkeypatch.setattr(database, "migrations", lambda: steps[:1])
        monkeypatch.setattr(database, "_grant_tables", lambda *_: None)
        migrate(db)
        database.create_organization(db, "acme")
        # As the version of that time did it.
        db.execute("INSERT INTO aibom.memberships (org_id, login)"
                   " SELECT org_id, 'alice' FROM aibom.organizations")
        monkeypatch.setattr(database, "migrations", lambda: steps)
        monkeypatch.setattr(database, "_grant_tables", rights[1])
        assert migrate(db) == STEPS[1:]
    with _open(site) as queue:
        assert queue.submit("shop", "dir:good", create=True).state == "queued"


def test_the_commands(
    site: Site, root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(login: str, *arguments: str, code: int = 0) -> str:
        monkeypatch.setenv("AIBOM_DATABASE_URL", site.address(login))
        done = CliRunner().invoke(app, ["store", *arguments])
        assert done.exit_code == code, done.output
        return " ".join(done.output.split())

    handlers = [signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)]
    try:
        at = ("--org", "acme")
        made = run("alice", "submit", "dir:good", *at, "--project", "shop", "--create")
        assert made.startswith("queued: ")
        job = made.split()[1]
        assert run("alice", "worker", *at, "--once", "--root", str(root)) == f"{job} succeeded"
        out = tmp_path / "jobs.json"
        assert f"{job} succeeded shop/default dir:good attempt 1/3 run:" in run(
            "alice", "jobs", *at, "-o", str(out))
        assert json.loads(out.read_text(encoding="utf-8"))[0]["state"] == "succeeded"
        assert run("alice", "cancel", job, *at) == "succeeded"
        assert run("owner", "retention", "acme", "30") == "30 days"
        assert run("alice", "prune", *at) == "removed 0 run(s)"
        assert "no job" in run("bob", "cancel", job, "--org", "globex", code=2)
    finally:
        for number, handler in zip((signal.SIGINT, signal.SIGTERM), handlers, strict=True):
            signal.signal(number, handler)
    assert os.environ["AIBOM_DATABASE_URL"] and jobs.TRANSIENT
