"""The code's permission matrix must equal the APPROVED matrix (docs/phase-2-design.md section 5,
plus the Phase 3 additions approved as decision D11 in docs/phase-3-design.md section 13).

EXPECTED below is an independent copy of the approved table. If someone changes the code without
updating the design (or the reverse), this test fails.
"""

from __future__ import annotations

import pytest

from app.authz.permissions import (
    EMPLOYEE_BASELINE,
    PLATFORM_ADMIN_PERMISSIONS,
    ROLE_PERMISSIONS,
    Permission,
    Role,
    permissions_for_roles,
)

Y, N = True, False
# permission:                  platform, company_admin, hr_manager, it_admin, employee
EXPECTED: dict[str, tuple[bool, bool, bool, bool, bool]] = {
    "platform:companies":       (Y, N, N, N, N),
    "platform:bootstrap_admin": (Y, N, N, N, N),
    "self:read":                (Y, Y, Y, Y, Y),
    "self:activate":            (N, N, N, N, N),  # 3.5: only the onboarding principal holds it
    "company:read":             (N, Y, Y, Y, Y),
    "company:update":           (N, Y, N, N, N),
    "department:read":          (N, Y, Y, Y, Y),
    "department:manage":        (N, Y, Y, N, N),
    "employee:read_directory":  (N, Y, Y, Y, Y),
    "employee:read":            (N, Y, Y, Y, N),
    "employee:create":          (N, Y, Y, N, N),
    "employee:update":          (N, Y, Y, N, N),
    "employee:suspend":         (N, Y, Y, Y, N),
    "employee:reactivate":      (N, Y, Y, N, N),
    "employee:offboard":        (N, Y, Y, N, N),
    "employee:invite":          (N, Y, Y, N, N),  # D11, approved 2026-11-22
    "credential:read":          (N, Y, N, Y, N),  # D11 (3.7): passkey metadata - never keys or secrets
    "credential:reset":         (N, Y, N, Y, N),  # D11 (3.7): the audited IT passkey reset
    "self:manage_passkeys":     (N, Y, Y, Y, Y),  # 3.7, self-service option 1: every active employee
    "role:read":                (N, Y, Y, Y, N),
    "role:assign":              (N, Y, N, N, N),
}  # fmt: skip

PRINCIPALS = {
    "platform_admin": PLATFORM_ADMIN_PERMISSIONS,
    "company_admin": permissions_for_roles(["company_admin"]),
    "hr_manager": permissions_for_roles(["hr_manager"]),
    "it_admin": permissions_for_roles(["it_admin"]),
    "employee": permissions_for_roles([]),
}


def test_expected_matrix_covers_every_permission_exactly() -> None:
    assert set(EXPECTED) == {p.value for p in Permission}


@pytest.mark.parametrize("permission", sorted(EXPECTED))
@pytest.mark.parametrize("column, principal", list(enumerate(PRINCIPALS)))
def test_code_matches_the_approved_matrix(permission, column, principal) -> None:
    expected = EXPECTED[permission][column]
    actual = Permission(permission) in PRINCIPALS[principal]
    assert actual == expected, f"{principal} / {permission}: expected {expected}, code says {actual}"


def test_every_role_includes_the_employee_baseline() -> None:
    for role in Role:
        assert EMPLOYEE_BASELINE <= permissions_for_roles([role.value])


def test_roles_are_additive() -> None:
    combined = permissions_for_roles(["hr_manager", "it_admin"])
    assert combined == ROLE_PERMISSIONS[Role.HR_MANAGER] | ROLE_PERMISSIONS[Role.IT_ADMIN] | EMPLOYEE_BASELINE


def test_platform_admin_has_no_access_to_company_data() -> None:
    company_permissions = {p for p in Permission if not p.value.startswith(("platform:", "self:"))}
    assert not (PLATFORM_ADMIN_PERMISSIONS & company_permissions)


def test_separation_of_duties() -> None:
    assert Permission.ROLE_ASSIGN not in permissions_for_roles(["hr_manager"])  # HR cannot grant roles
    assert Permission.EMPLOYEE_REACTIVATE not in permissions_for_roles(["it_admin"])  # IT locks, HR unlocks
    assert Permission.EMPLOYEE_CREATE not in permissions_for_roles(["it_admin"])
    assert Permission.EMPLOYEE_INVITE not in permissions_for_roles(["it_admin"])  # IT does not onboard
    assert Permission.EMPLOYEE_INVITE not in PLATFORM_ADMIN_PERMISSIONS  # bootstrap flow instead
    # D11 (3.7): HR onboards people but never touches their credentials; platform admins touch neither.
    for credential_permission in (Permission.CREDENTIAL_READ, Permission.CREDENTIAL_RESET):
        assert credential_permission not in permissions_for_roles(["hr_manager"])
        assert credential_permission not in PLATFORM_ADMIN_PERMISSIONS
        assert credential_permission not in EMPLOYEE_BASELINE
    assert Permission.SELF_MANAGE_PASSKEYS not in PLATFORM_ADMIN_PERMISSIONS  # they have no tenant passkeys


def test_unknown_role_names_grant_nothing() -> None:
    assert permissions_for_roles(["superuser", "root", ""]) == EMPLOYEE_BASELINE


def test_self_activate_is_held_by_no_role_and_is_all_the_onboarding_principal_holds() -> None:
    import uuid

    from app.authz.principal import OnboardingPrincipal

    assert Permission.SELF_ACTIVATE not in EMPLOYEE_BASELINE
    assert Permission.SELF_ACTIVATE not in PLATFORM_ADMIN_PERMISSIONS
    assert all(Permission.SELF_ACTIVATE not in granted for granted in ROLE_PERMISSIONS.values())
    onboarding = OnboardingPrincipal(
        subject=uuid.uuid4(),
        employee_id=uuid.uuid4(),
        company_id=uuid.uuid4(),
        status="invited",
        auth_time=None,
    )
    assert onboarding.permissions == {Permission.SELF_ACTIVATE}  # nothing else, whatever roles exist
