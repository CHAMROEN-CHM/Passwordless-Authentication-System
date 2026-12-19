"""Phase 5 (D3): HR access is never part of creating an employee - only `grant_role` gives it, after activation,
with its Keycloak synchronisation. The guard runs first, before any database or Keycloak work."""

from __future__ import annotations

import pytest

from app.services.employees import create_employee

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize("roles", [("hr_app_user",), ("company_admin", "hr_app_user")])
async def test_create_employee_refuses_hr_access_before_doing_anything(roles) -> None:
    with pytest.raises(ValueError, match="hr_app_user"):
        await create_employee(
            None,  # type: ignore[arg-type] - never reached: the guard comes first
            None,  # type: ignore[arg-type]
            email="new@co.test",
            first_name="New",
            last_name="Person",
            job_title=None,
            department_id=None,
            roles=roles,
        )
