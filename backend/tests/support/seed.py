"""Test data: complete fake companies, inserted directly by the superuser (bypassing RLS).

Every company gets one employee per role and per status, two departments, some audit events,
invitations and known passkeys, so every isolation test has real rows from BOTH companies to
(fail to) see.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass, field

from sqlalchemy import Connection, text


def token_hash(token: str) -> bytes:
    """SHA-256 of an invitation token, as stored in accesshub.invitations.token_hash."""
    return hashlib.sha256(token.encode("ascii")).digest()


@dataclass
class SeededInvitation:
    id: uuid.UUID
    token: str  # test-only: the real API never keeps the token
    status: str

    @property
    def token_hash(self) -> bytes:
        return token_hash(self.token)


@dataclass
class SeededEmployee:
    id: uuid.UUID
    keycloak_user_id: uuid.UUID
    email: str
    status: str
    roles: tuple[str, ...]


@dataclass
class SeededCompany:
    id: uuid.UUID
    slug: str
    keycloak_org_id: uuid.UUID
    departments: dict[str, uuid.UUID] = field(default_factory=dict)
    employees: dict[str, SeededEmployee] = field(default_factory=dict)
    invitations: dict[str, SeededInvitation] = field(default_factory=dict)  # by employee label
    passkeys: dict[str, str] = field(default_factory=dict)  # employee label -> Keycloak credential id
    access_requests: dict[str, uuid.UUID] = field(default_factory=dict)  # employee label -> latest request id

    @property
    def all_employee_ids(self) -> list[uuid.UUID]:
        return [e.id for e in self.employees.values()]


# label -> (status, roles)
EMPLOYEE_PLAN: dict[str, tuple[str, tuple[str, ...]]] = {
    "company_admin": ("active", ("company_admin",)),
    "hr_manager": ("active", ("hr_manager",)),
    "it_admin": ("active", ("it_admin",)),
    "employee": ("active", ()),
    "invited": ("invited", ()),
    "suspended": ("suspended", ()),
    "offboarded": ("offboarded", ()),
}


def seed_company(conn: Connection, label: str) -> SeededCompany:
    suffix = uuid.uuid4().hex[:8]
    company = SeededCompany(id=uuid.uuid4(), slug=f"{label}-{suffix}", keycloak_org_id=uuid.uuid4())
    conn.execute(
        text(
            "INSERT INTO accesshub.companies (id, name, slug, keycloak_org_id) VALUES (:id, :name, :slug, :org)"
        ),
        {
            "id": company.id,
            "name": f"{label.title()} Ltd",
            "slug": company.slug,
            "org": company.keycloak_org_id,
        },
    )
    for dept in ("engineering", "finance"):
        dept_id = uuid.uuid4()
        conn.execute(
            text("INSERT INTO accesshub.departments (id, company_id, name) VALUES (:id, :c, :n)"),
            {"id": dept_id, "c": company.id, "n": dept.title()},
        )
        company.departments[dept] = dept_id

    for person, (status, roles) in EMPLOYEE_PLAN.items():
        employee = SeededEmployee(
            id=uuid.uuid4(),
            keycloak_user_id=uuid.uuid4(),
            email=f"{person}.{suffix}@{label}.test",
            status=status,
            roles=roles,
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employees (id, company_id, keycloak_user_id, email, first_name, last_name,"
                " department_id, status, offboarded_at) VALUES (:id, :c, :sub, :email, :fn, :ln, :dept, :status,"
                " CASE WHEN :status = 'offboarded' THEN now() END)"
            ),
            {
                "id": employee.id,
                "c": company.id,
                "sub": employee.keycloak_user_id,
                "email": employee.email,
                "fn": person.replace("_", " ").title(),
                "ln": label.title(),
                "dept": company.departments["engineering"],
                "status": status,
            },
        )
        for role in roles:
            conn.execute(
                text(
                    "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                    " VALUES (:c, :e, :r, :by)"
                ),
                {"c": company.id, "e": employee.id, "r": role, "by": employee.keycloak_user_id},
            )
        company.employees[person] = employee

    conn.execute(
        text(
            "INSERT INTO accesshub.audit_events (company_id, actor_type, action, outcome, request_id, details)"
            " VALUES (:c, 'system', 'company.created', 'success', :rid, CAST(:d AS jsonb))"
        ),
        {"c": company.id, "rid": uuid.uuid4(), "d": json.dumps({"seed": label})},
    )

    # The invited employee has an open invitation; the active employee finished onboarding earlier.
    company.invitations["invited"] = seed_invitation(conn, company, "invited", status="pending")
    company.invitations["employee"] = seed_invitation(conn, company, "employee", status="completed")
    credential_id = str(uuid.uuid4())
    conn.execute(
        text(
            "INSERT INTO accesshub.known_passkeys (company_id, employee_id, credential_id, label)"
            " VALUES (:c, :e, :cred, 'Seeded laptop')"
        ),
        {"c": company.id, "e": company.employees["employee"].id, "cred": credential_id},
    )
    company.passkeys["employee"] = credential_id
    # Phase 6: one CLOSED request (pending more than 24 hours ago, never decided). Closed on purpose: an open
    # request or a running grant would change what the seeded people may do in every other test.
    company.access_requests["employee"] = seed_access_request(conn, company, "employee", shape="expired")
    return company


_SEED_COLUMNS = (
    "(id, company_id, employee_id, token_hash, sent_to_email, purpose, created_by_sub,"
    " created_at, expires_at, redeemed_at, completed_at, closed_at, status)"
)
# status -> purpose, creator, age and outcome timestamps (all consistent with the table's CHECK
# constraints). "expired_pending" is a pending invitation whose time has run out.
_INVITATION_SHAPES = {
    "pending": "'onboarding', :by, now(), now() + interval '30 minutes', NULL, NULL, NULL, 'pending'",
    "completed": "'onboarding', :by, now() - interval '2 hours', now() - interval '90 minutes',"
    " now() - interval '115 minutes', now() - interval '110 minutes', NULL, 'completed'",
    "expired_pending": "'onboarding', :by, now() - interval '40 minutes', now() - interval '10 minutes',"
    " NULL, NULL, NULL, 'pending'",
    "stale_redeemed": "'onboarding', :by, now() - interval '50 minutes', now() - interval '20 minutes',"
    " now() - interval '45 minutes', NULL, NULL, 'redeemed'",
    # Redeemed 5 minutes ago: inside the 30-minute activation window (step 3.5).
    "redeemed": "'onboarding', :by, now() - interval '10 minutes', now() + interval '20 minutes',"
    " now() - interval '5 minutes', NULL, NULL, 'redeemed'",
}


def seed_invitation(
    conn: Connection, company: SeededCompany, person: str, *, status: str
) -> SeededInvitation:
    employee = company.employees[person]
    token = secrets.token_urlsafe(32)
    invitation = SeededInvitation(id=uuid.uuid4(), token=token, status=status)
    shape = _INVITATION_SHAPES[status]  # from the fixed table above, never from user input
    statement = f"INSERT INTO accesshub.invitations {_SEED_COLUMNS} VALUES (:id, :c, :e, :h, :email, {shape})"  # noqa: S608
    conn.execute(
        text(statement),
        {
            "id": invitation.id,
            "c": company.id,
            "e": employee.id,
            "h": token_hash(token),
            "email": employee.email,
            "by": company.employees["hr_manager"].keycloak_user_id,
        },
    )
    return invitation


# Phase 6: privileged access requests in every shape a test needs, all consistent with migration 0007's
# CHECK constraints (inserted by the superuser: the trigger only guards UPDATEs). `:by` is the company admin.
_ACCESS_REQUEST_COLUMNS = (
    "(id, company_id, employee_id, role, duration_minutes, reason, status, requested_at,"
    " decided_by_employee_id, decided_at, expires_at, closed_by_employee_id, closed_at, close_reason)"
)
_ACCESS_REQUEST_SHAPES = {
    # still pending, inside its 24 hours
    "pending": "'pending', now() - interval '5 minutes', NULL, NULL, NULL, NULL, NULL, NULL",
    # pending, but asked 25 hours ago: its time is over, nothing has stored 'expired' yet
    "stale_pending": "'pending', now() - interval '25 hours', NULL, NULL, NULL, NULL, NULL, NULL",
    # approved 5 minutes ago for :minutes minutes: RUNNING
    "running": "'approved', now() - interval '10 minutes', :by, now() - interval '5 minutes',"
    " now() - interval '5 minutes' + make_interval(mins => CAST(:minutes AS integer)), NULL, NULL, NULL",
    # approved, and its time is over (status still 'approved': nothing has stored 'expired' yet)
    "over": "'approved', now() - make_interval(mins => CAST(:minutes AS integer) + 65), :by, now() - make_interval(mins => CAST(:minutes AS integer) + 60),"
    " now() - interval '60 minutes', NULL, NULL, NULL",
    # pending two days ago, closed as expired after 24 hours
    "expired": "'expired', now() - interval '2 days', NULL, NULL, NULL, NULL,"
    " now() - interval '1 day', NULL",
}


def seed_access_request(
    conn: Connection,
    company: SeededCompany,
    person: str,
    *,
    shape: str,
    role: str = "it_admin",
    minutes: int = 60,
    decider: str = "company_admin",
) -> uuid.UUID:
    request_id = uuid.uuid4()
    values = _ACCESS_REQUEST_SHAPES[shape]  # from the fixed table above, never from user input
    statement = (
        f"INSERT INTO accesshub.privileged_access_requests {_ACCESS_REQUEST_COLUMNS}"  # noqa: S608
        f" VALUES (:id, :c, :e, :role, :minutes, 'Seeded request for tests', {values})"
    )
    conn.execute(
        text(statement),
        {
            "id": request_id,
            "c": company.id,
            "e": company.employees[person].id,
            "role": role,
            "minutes": minutes,
            "by": company.employees[decider].id,
        },
    )
    company.access_requests[person] = request_id
    return request_id


def seed_invited_employee(conn: Connection, company: SeededCompany, label: str) -> SeededEmployee:
    """One more INVITED employee (no roles) for tests that need a fresh one; registered under `label`."""
    employee = SeededEmployee(
        id=uuid.uuid4(),
        keycloak_user_id=uuid.uuid4(),
        email=f"{label}.{uuid.uuid4().hex[:8]}@{company.slug}.test",
        status="invited",
        roles=(),
    )
    conn.execute(
        text(
            "INSERT INTO accesshub.employees (id, company_id, keycloak_user_id, email, first_name, last_name,"
            " department_id) VALUES (:id, :c, :sub, :email, 'Invited', 'Person', :dept)"
        ),
        {
            "id": employee.id,
            "c": company.id,
            "sub": employee.keycloak_user_id,
            "email": employee.email,
            "dept": company.departments["engineering"],
        },
    )
    company.employees[label] = employee
    return employee


def seed_platform_admin(conn: Connection) -> uuid.UUID:
    sub = uuid.uuid4()
    conn.execute(text("INSERT INTO accesshub.platform_admins (keycloak_user_id) VALUES (:s)"), {"s": sub})
    return sub
