"""Phase 6 (basic PAM, ADR-0009) rules that need no database: how a temporary role joins the principal's
permissions, which grant an action is attributed to, and what a request may contain.

The database-clock expiry, the trigger, RLS and the API are tested against PostgreSQL in
tests/integration/test_migration_0007.py and tests/integration/test_api_privileged_access.py.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.api.v1.schemas import AccessRequestCreate
from app.authz.permissions import Permission as P
from app.authz.permissions import permissions_for_roles
from app.authz.principal import Elevation, TenantPrincipal


def _principal(standing: set[str], *elevated: str) -> TenantPrincipal:
    soon = datetime.now(UTC) + timedelta(minutes=30)
    return TenantPrincipal(
        subject=uuid.uuid4(),
        employee_id=uuid.uuid4(),
        company_id=uuid.uuid4(),
        roles=frozenset(standing),
        elevations=tuple(Elevation(uuid.uuid4(), role, soon, 1800) for role in elevated),
    )


def test_without_a_grant_nothing_changes() -> None:
    bob = _principal(set())
    assert bob.permissions == permissions_for_roles([]) == bob.standing_permissions
    assert bob.elevation_for(P.SELF_READ) is None


def test_a_running_grant_adds_exactly_its_roles_permissions() -> None:
    bob = _principal(set(), "hr_manager")

    assert bob.permissions == permissions_for_roles(["hr_manager"])
    assert P.EMPLOYEE_CREATE in bob.permissions and P.EMPLOYEE_CREATE not in bob.standing_permissions
    assert bob.roles == frozenset()  # `roles` stays the STANDING roles: R3 and the console never see a grant
    assert P.ROLE_ASSIGN not in bob.permissions and P.PRIVILEGED_APPROVE not in bob.permissions


def test_an_action_is_attributed_to_the_grant_only_when_no_standing_role_allows_it() -> None:
    carol = _principal({"it_admin"}, "hr_manager")  # standing it_admin, temporary hr_manager
    grant = carol.elevations[0]

    assert carol.elevation_for(P.EMPLOYEE_CREATE) is grant  # only hr_manager allows it
    assert carol.elevation_for(P.EMPLOYEE_SUSPEND) is None  # her standing it_admin already allows it
    assert carol.elevation_for(P.SELF_READ) is None  # baseline
    assert carol.elevation_for(P.ROLE_ASSIGN) is None  # nobody allows it (the route denies first)


def test_the_audit_tag_names_the_exact_request_and_role() -> None:
    grant = _principal(set(), "it_admin").elevations[0]
    assert grant.audit_tag() == {"access_request_id": str(grant.access_request_id), "role": "it_admin"}


GOOD = {"role": "hr_manager", "duration_minutes": 30, "reason": "Payroll correction INC-42"}


def test_a_well_formed_request_is_accepted_and_trimmed() -> None:
    body = AccessRequestCreate.model_validate({**GOOD, "reason": "   Payroll correction INC-42  "})
    assert (body.role, body.duration_minutes, body.reason) == ("hr_manager", 30, "Payroll correction INC-42")


@pytest.mark.parametrize(
    "change",
    [
        {"role": "company_admin"},  # decision Q2: never temporary
        {"role": "hr_app_user"},
        {"role": "HR_MANAGER"},
        {"duration_minutes": 10},
        {"duration_minutes": 480},
        {"duration_minutes": "30"},
        {"duration_minutes": 30.5},
        {"reason": "too short"},  # 9 characters
        {"reason": "x" * 501},
        {"reason": "line one\nline two"},  # one line of plain text
        {"reason": "tab\tinside the reason"},
        {"employee_id": str(uuid.uuid4())},  # cannot ask on someone else's behalf
        {"company_id": str(uuid.uuid4())},
        {"status": "approved"},
        {"expires_at": "2099-01-01T00:00:00Z"},
        {"decided_by_employee_id": str(uuid.uuid4())},
    ],
)
def test_anything_else_is_refused(change) -> None:
    with pytest.raises(ValidationError):
        AccessRequestCreate.model_validate({**GOOD, **change})


@pytest.mark.parametrize("minutes", [15, 30, 60, 120, 240])
def test_the_five_approved_durations(minutes) -> None:
    assert AccessRequestCreate.model_validate({**GOOD, "duration_minutes": minutes}).duration_minutes == minutes
