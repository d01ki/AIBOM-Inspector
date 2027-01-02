"""Connection, migrations and the administrator's part of the store.

Needs ``pip install "aibom[db]"``.  The address comes from ``AIBOM_DATABASE_URL`` only:
on a command line, a password would be visible to every user of the machine.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from importlib import resources
from typing import TYPE_CHECKING, Any, NamedTuple

from aibom.redaction import redact_secrets

if TYPE_CHECKING:
    import psycopg

DATABASE_URL = "AIBOM_DATABASE_URL"
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_LOCK = 4_120_260_101  # any constant; keeps two migrations from running at once
#: What a login may do.  There is no DELETE, and UPDATE only for the progress
#: of a job and for what people say about an asset.
_READ = ("organizations", "schema_migrations", "audit_log")
_APPEND = (
    "projects", "environments", "assets", "asset_versions", "snapshots", "snapshot_components",
    "snapshot_relationships", "snapshot_signals", "evidence", "runs", "jobs",
    "asset_details",
)
#: Columns that a login gives; the database fills in who and when.
_ADD = {
    "policy_results": (
        "org_id", "project_id", "run_id", "policy_number", "baseline_run", "blocked", "result",
    ),
    "approval_requests": (
        "org_id", "project_id", "environment_id", "rule", "subject", "item", "finding",
        "policy_number", "run_id", "reason", "expires_at",
    ),
    "approval_decisions": ("org_id", "request_id", "decision", "note"),
    "policies": ("org_id", "number", "version", "digest", "body"),  # admins, by a policy
}
#: Each one may do what the ones before it may.
ROLES = ("viewer", "developer", "approver", "admin")
_CHANGE = {
    "jobs": (
        "state", "attempts", "not_before", "cancel_requested", "lease", "lease_until", "reason",
        "run_id", "finished_at",
    ),
    "asset_details": ("owner", "criticality", "updated_at", "updated_by"),
    "projects": ("department",),
    "organizations": ("retention_days",),
}


class StoreError(Exception):
    """A request that the store cannot fulfil; the message is safe to show."""


class NotFound(StoreError):
    """It does not exist, or it belongs to an organization that is not open."""


class Conflict(StoreError):
    """A run id that is stored already with another content."""


class Migration(NamedTuple):
    version: int
    name: str
    sql: str
    checksum: str


def driver() -> Any:
    """psycopg, imported only when the store is used."""
    try:
        import psycopg
    except ImportError:
        raise StoreError(
            'the store needs the PostgreSQL driver: pip install "aibom[db]"'
        ) from None
    return psycopg


@contextmanager
def connect(url: str | None = None) -> Iterator[psycopg.Connection[Any]]:
    """One connection; database errors leave here as :class:`StoreError`."""
    psycopg = driver()
    url = url or os.environ.get(DATABASE_URL)
    if not url:
        raise StoreError(f"set {DATABASE_URL} to the address of the database")
    try:
        options = psycopg.conninfo.conninfo_to_dict(url)
    except psycopg.Error:
        raise StoreError(f"{DATABASE_URL} is not a valid PostgreSQL address") from None
    options.setdefault("connect_timeout", 10)
    options.setdefault("application_name", "aibom")
    try:
        with psycopg.connect(**options, autocommit=True) as connection:
            yield connection
    except psycopg.Error as exc:
        raise StoreError(_message(exc)) from None


def _message(error: Any) -> str:
    """The server's first line.  Its DETAIL quotes row contents, so it is left out."""
    primary = error.diag.message_primary or str(error).strip().split("\n")[0]
    return f"database: {redact_secrets(primary)}"


# -- migrations ----------------------------------------------------------------------


def migrations() -> list[Migration]:
    found = []
    for item in (resources.files("aibom.store") / "migrations").iterdir():
        if match := re.fullmatch(r"(\d{4})_(\w+)\.sql", item.name):
            sql = item.read_text(encoding="utf-8").replace("\r\n", "\n")
            checksum = hashlib.sha256(sql.encode()).hexdigest()
            found.append(Migration(int(match[1]), match[2], sql, checksum))
    return sorted(found)


def migrate(connection: psycopg.Connection[Any]) -> list[str]:
    """Apply what is missing, each step in its own transaction; returns their names."""
    connection.execute("SELECT pg_advisory_lock(%s)", (_LOCK,))  # until the last step is done
    try:
        return _migrate(connection)
    finally:
        if not connection.broken:
            connection.execute("SELECT pg_advisory_unlock(%s)", (_LOCK,))


def _migrate(connection: psycopg.Connection[Any]) -> list[str]:
    done = []
    for step in migrations():
        with connection.transaction():
            connection.execute("CREATE SCHEMA IF NOT EXISTS aibom")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS aibom.schema_migrations (version integer PRIMARY KEY,"
                " name text NOT NULL, checksum text NOT NULL,"
                " applied_at timestamptz NOT NULL DEFAULT now())"
            )
            if step.version in _applied(connection):
                continue
            connection.execute(step.sql.encode())
            connection.execute(
                "INSERT INTO aibom.schema_migrations (version, name, checksum) VALUES (%s, %s, %s)",
                (step.version, step.name, step.checksum),
            )
            done.append(f"{step.version:04d}_{step.name}")
    if done:  # members from before need the rights to what is new
        with connection.transaction():
            for (login,) in connection.execute(
                "SELECT DISTINCT m.login::text FROM aibom.memberships m"
                " JOIN pg_roles r ON r.rolname = m.login"
            ).fetchall():
                _grant_tables(connection, login)
    return done


def _applied(connection: psycopg.Connection[Any]) -> set[int]:
    """The versions that are in the database, if they are the ones known here."""
    known = {step.version: step for step in migrations()}
    rows = connection.execute("SELECT version, checksum FROM aibom.schema_migrations").fetchall()
    for version, checksum in rows:
        if version not in known:
            raise StoreError(
                f"the database has schema version {version}, this aibom knows {max(known)}: "
                "update aibom"
            )
        if known[version].checksum != checksum:
            raise StoreError(f"schema version {version} of the database is not the one of aibom")
    return {version for version, _ in rows}


def check_schema(connection: psycopg.Connection[Any]) -> None:
    missing = "the database is not prepared for this aibom: run `aibom store migrate`"
    exists = connection.execute("SELECT to_regclass('aibom.schema_migrations')").fetchone()
    if exists is None or exists[0] is None:
        raise StoreError(missing)
    if _applied(connection) != {step.version for step in migrations()}:
        raise StoreError(missing)


# -- organizations, by the owner of the tables ---------------------------------------


def check_slug(value: str, what: str) -> str:
    if not SLUG.fullmatch(value):
        raise StoreError(
            f"{what} must be 1 to 63 lowercase letters, digits or hyphens, and not start "
            "with a hyphen"
        )
    return value


def create_organization(connection: psycopg.Connection[Any], slug: str) -> bool:
    """False if it exists already."""
    check_schema(connection)
    check_slug(slug, "an organization")
    return connection.execute(
        "INSERT INTO aibom.organizations (slug) VALUES (%s) ON CONFLICT DO NOTHING", (slug,)
    ).rowcount == 1


def grant(
    connection: psycopg.Connection[Any], slug: str, login: str, role: str | None = None,
    departments: list[str] | None = None,
) -> None:
    """Let a database login open an organization.

    None keeps what it has; a new one is a developer for all departments.
    """
    check_schema(connection)
    if role is not None and role not in ROLES:
        raise StoreError(f"a role is one of: {', '.join(ROLES)}")
    for name in departments or []:
        check_slug(name, "a department")
    known = connection.execute(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = %s", (login,)
    ).fetchone()
    if known is None:
        raise NotFound(f"the database has no login '{login}'")
    if known[0]:
        raise StoreError(f"'{login}' is not bound by row-level security; use an ordinary login")
    with connection.transaction():
        found = connection.execute(
            "INSERT INTO aibom.memberships AS m (org_id, login, role, departments)"
            " SELECT org_id, %(login)s, coalesce(%(role)s, 'developer'), %(departments)s::text[]"
            " FROM aibom.organizations WHERE slug = %(slug)s"
            " ON CONFLICT (org_id, login) DO UPDATE SET role = coalesce(%(role)s, m.role),"
            "  departments = coalesce(excluded.departments, m.departments)",
            {"login": login, "role": role, "slug": slug,
             "departments": departments or None},
        )
        if found.rowcount != 1:
            raise NotFound(f"no organization '{slug}'")
        _grant_tables(connection, login)


def _grant_tables(connection: psycopg.Connection[Any], login: str) -> None:
    sql = driver().sql
    who = sql.Identifier(login)
    for statement, tables in (("SELECT", _READ), ("SELECT, INSERT", _APPEND)):
        listed = sql.SQL(", ").join(sql.Identifier("aibom", table) for table in tables)
        connection.execute(
            sql.SQL("GRANT {} ON {} TO {}").format(sql.SQL(statement), listed, who)
        )
    for table, names in _CHANGE.items():
        columns = sql.SQL(", ").join(sql.Identifier(name) for name in names)
        connection.execute(
            sql.SQL("GRANT UPDATE ({}) ON {} TO {}").format(
                columns, sql.Identifier("aibom", table), who
            )
        )
    for table, names in _ADD.items():
        columns = sql.SQL(", ").join(sql.Identifier(name) for name in names)
        connection.execute(
            sql.SQL("REVOKE ALL ON {} FROM {}").format(sql.Identifier("aibom", table), who)
        )
        connection.execute(
            sql.SQL("GRANT SELECT, INSERT ({}) ON {} TO {}").format(
                columns, sql.Identifier("aibom", table), who
            )
        )
    connection.execute(sql.SQL("GRANT USAGE ON SCHEMA aibom TO {}").format(who))
    connection.execute(
        sql.SQL(
            "GRANT EXECUTE ON FUNCTION aibom.is_member(uuid), aibom.current_org(),"
            " aibom.prune(), aibom.current_role_name(), aibom.may_decide(uuid, text),"
            " aibom.sees_department(text), aibom.own_department(), aibom.open_projects(),"
            " aibom.is_admin(), aibom.members(), aibom.change_member(text, text, text[]) TO {}"
        ).format(who)
    )


def set_retention(connection: psycopg.Connection[Any], slug: str, days: int | None) -> None:
    """How long results of an organization are kept; None keeps them."""
    check_schema(connection)
    if days is not None and not 1 <= days <= 36500:
        raise StoreError("the period must be 1 to 36500 days")
    with connection.transaction():
        row = connection.execute(
            "SELECT org_id FROM aibom.organizations WHERE slug = %s", (slug,)
        ).fetchone()
        if row is None:
            raise NotFound(f"no organization '{slug}'")
        open_as_admin(connection, row[0])
        connection.execute(
            "UPDATE aibom.organizations SET retention_days = %s WHERE org_id = %s", (days, row[0])
        )


def open_as_admin(connection: psycopg.Connection[Any], org: Any) -> None:
    """Inside of a transaction, for what the owner of the tables and an admin may do."""
    connection.execute("SELECT set_config('aibom.org', %s, true)", (str(org),))
    row = connection.execute(
        "SELECT aibom.current_role_name() IS NULL OR aibom.is_admin()"
    ).fetchone()
    if row is None or not row[0]:
        raise StoreError("this needs the role admin, for all departments")


def revoke(connection: psycopg.Connection[Any], slug: str, login: str) -> bool:
    """False if the login was not a member."""
    check_schema(connection)
    return connection.execute(
        "DELETE FROM aibom.memberships m USING aibom.organizations o"
        " WHERE o.org_id = m.org_id AND o.slug = %s AND m.login = %s",
        (slug, login),
    ).rowcount == 1
