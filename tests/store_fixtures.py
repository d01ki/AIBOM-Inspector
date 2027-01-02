"""A database with two organizations, and results to put into it."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aibom.cli import app
from aibom.store import database
from aibom.store.database import connect, create_organization, grant, migrate
from tests.postgres import server

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable-ai-app"
STEPS = [f"{step.version:04d}_{step.name}" for step in database.migrations()]


@pytest.fixture(scope="module")
def admin() -> Iterator[str]:
    with server() as address:
        if address is None:
            if os.environ.get("AIBOM_REQUIRE_POSTGRES"):
                pytest.fail("PostgreSQL is required here, but initdb was not found")
            pytest.skip("PostgreSQL (initdb) is not installed")
        with connect(address) as db:
            for login in ("owner", "alice", "bob", "web"):
                db.execute(f"CREATE ROLE {login} LOGIN")
        yield address


class Site:
    """One database with two organizations; `web` is a member of both."""

    def __init__(self, admin: str, name: str) -> None:
        self._base = admin.replace("dbname=postgres", f"dbname={name}")

    def address(self, login: str) -> str:
        return self._base.replace("user=admin", f"user={login}")


@pytest.fixture
def site(admin: str) -> Iterator[Site]:
    name = f"t{os.urandom(6).hex()}"
    with connect(admin) as db:
        db.execute(f"CREATE DATABASE {name} OWNER owner")
    made = Site(admin, name)
    with connect(made.address("owner")) as db:
        assert migrate(db) == STEPS
        for organization, login in (("acme", "alice"), ("globex", "bob")):
            assert create_organization(db, organization)
            grant(db, organization, login)
            grant(db, organization, "web")
    yield made
    with connect(admin) as db:
        db.execute(f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> list[str]:
    """Three scans: a fixture twice, and then a version of it with another model."""
    folder = tmp_path_factory.mktemp("results")
    changed = folder / "app"
    changed.mkdir()
    (changed / "main.py").write_text(
        'from openai import OpenAI\nOpenAI().responses.create(model="gpt-4.1", input="x")\n',
        encoding="utf-8",
    )
    texts = []
    for number, target in enumerate((FIXTURE, FIXTURE, changed)):
        out = folder / f"{number}.json"
        done = CliRunner().invoke(
            app, ["scan", str(target), "-q", "--with-findings", "-o", str(out)]
        )
        assert done.exit_code == 0, done.output
        document = json.loads(out.read_text(encoding="utf-8"))
        document["metadata"]["created_at"] = f"2026-0{number + 1}-10T12:00:00+00:00"
        texts.append(json.dumps(document))
    return texts
