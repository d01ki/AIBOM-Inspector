"""Members and departments, by an admin of the organization.

The database decides; see migrations 0005 and 0006.  Adding a login needs rights on the
tables, so that stays with their owner (:func:`aibom.store.database.grant`).
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel

from aibom.store.database import ROLES, NotFound, StoreError, check_slug
from aibom.store.results import OrgStore


class Member(BaseModel):
    login: str
    role: str
    departments: list[str] | None  # None: all
    since: datetime


def members(store: OrgStore) -> list[Member]:
    store.need("admin")
    with store.transaction() as db:
        rows = db.execute("SELECT * FROM aibom.members()").fetchall()
    return [Member(login=a, role=b, departments=c, since=d) for a, b, c, d in rows]


def change_member(
    store: OrgStore, login: str, role: str, departments: list[str] | None
) -> None:
    store.need("admin")
    if role not in ROLES:
        raise StoreError(f"a role is one of: {', '.join(ROLES)}")
    for name in departments or []:
        check_slug(name, "a department")
    with store.transaction() as db:
        row = db.execute(
            "SELECT aibom.change_member(%s, %s, %s::text[])", (login, role, departments or None)
        ).fetchone()
    if row is None or not row[0]:
        raise NotFound(f"no member '{login}'; the owner of the tables adds one with `grant`")


def set_department(store: OrgStore, project: str, department: str | None) -> None:
    """Whose project it is.  None: seen only by members of all departments."""
    store.need("admin")
    if department is not None:
        check_slug(department, "a department")
    with store.transaction() as db:
        db.execute(
            "UPDATE aibom.projects SET department = %s WHERE org_id = %s AND project_id = %s",
            (department, store.organization_id, store.place(project, None)[0]),
        )
