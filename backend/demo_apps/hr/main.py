"""HR demo application (Phase 4.2). Run (only on the loopback interface, never 0.0.0.0):

    cd backend
    .venv/Scripts/python -m uvicorn demo_apps.hr.main:create_app --factory --host 127.0.0.1 --port 8001

It needs `HR_APP_CLIENT_SECRET` (environment or the git-ignored `.env`; adding it needs separate approval, see
docs/phase-4-plan.md section 18) and the `hr-app` client in the realm named by `HR_APP_ISSUER`. All
authentication, session and logout logic lives in the shared `demo_apps.oidc` module.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable

import httpx
from fastapi import FastAPI

from demo_apps.oidc.app import create_relying_party_app
from demo_apps.oidc.config import HrSettings
from demo_apps.records_content import RecordsContent
from demo_apps.tenant_data import Record, pick, record_id

FIRST_NAMES = ("Avery", "Jordan", "Riley", "Morgan", "Quinn", "Rowan", "Sasha", "Taylor", "Emery", "Kai")
LAST_NAMES = ("Lee", "Patel", "Novak", "Garcia", "Okafor", "Silva", "Kim", "Haddad", "Larsen", "Mensah")
DEPARTMENTS = ("Engineering", "Finance", "People", "Sales", "Operations", "Security")
TITLES = ("Analyst", "Engineer", "Manager", "Specialist", "Coordinator", "Lead")
EMPLOYEE_COUNT = 8


def employees(organization_id: uuid.UUID) -> list[Record]:
    """Fictional employees of ONE organization (deterministic per organization id)."""
    records = []
    for number in range(EMPLOYEE_COUNT):
        name = (
            f"{pick(organization_id, 'employee', number, 'first', FIRST_NAMES)} "
            f"{pick(organization_id, 'employee', number, 'last', LAST_NAMES)}"
        )
        records.append(
            Record(
                id=record_id(organization_id, "employee", number),
                organization_id=organization_id,
                kind="employee",
                fields=(
                    ("name", name),
                    ("department", pick(organization_id, "employee", number, "department", DEPARTMENTS)),
                    ("title", pick(organization_id, "employee", number, "title", TITLES)),
                ),
            )
        )
    return records


CONTENT = RecordsContent(
    section_title="Employee directory",
    path="/employees",
    singular="employee",
    columns=(("name", "Name"), ("department", "Department"), ("title", "Title")),
    build_records=employees,
    note="Fictional demo data, scoped to your organization only.",
)


def create_app(
    settings: HrSettings | None = None,
    *,
    http_client: httpx.AsyncClient | None = None,
    clock: Callable[[], float] = time.time,
) -> FastAPI:
    return create_relying_party_app(settings or HrSettings(), CONTENT, http_client=http_client, clock=clock)
