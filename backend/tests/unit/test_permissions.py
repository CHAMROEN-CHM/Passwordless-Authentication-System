"""The code's permission matrix must equal the APPROVED matrix (docs/phase-2-design.md section 5,
plus the Phase 3 additions approved as decision D11 in docs/phase-3-design.md section 13, and the Phase 6
basic-PAM additions approved on 2026-12-07: docs/phase-6-plan.md).

EXPECTED below is an independent copy of the approved table. If someone changes the code without
updating the design (or the reverse), this test fails.
"""

from __future__ import annotations

import pytest

from app.authz.permissions import (
    COMPANION_PERMISSIONS,
    ELEVATABLE_PERMISSIONS,
    ELEVATABLE_ROLES,
    EMPLOYEE_BASELINE,
    NEVER_TEMPORARY,
    PERMISSION_FAMILIES,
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
    "privileged:request":       (N, Y, Y, Y, Y),  # Phase 6: ask for a temporary role (approval needed)
    "privileged:approve":       (N, Y, N, N, N),  # Phase 6: decide / revoke requests (never your own)
    "audit:read_privileged":    (N, Y, N, N, N),  # Phase 6 (E6): the privileged-activity list, read-only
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


# ------------------------------------------------------------------ Phase 5: HR application access (D1, D2)


def test_every_role_has_a_permission_entry() -> None:
    assert set(ROLE_PERMISSIONS) == set(Role)


def test_hr_app_user_is_application_access_only() -> None:
    """D1: it grants NO AccessHub API permission - the holder keeps exactly the employee baseline."""
    assert Role("hr_app_user") is Role.HR_APP_USER
    assert ROLE_PERMISSIONS[Role.HR_APP_USER] == frozenset()
    assert permissions_for_roles(["hr_app_user"]) == EMPLOYEE_BASELINE
    assert permissions_for_roles(["hr_app_user", "it_admin"]) == permissions_for_roles(["it_admin"])


def test_only_company_admins_may_grant_or_revoke_hr_access() -> None:
    """D2: granting and revoking is `role:assign`, which only company_admin holds."""
    holders = {role for role, granted in ROLE_PERMISSIONS.items() if Permission.ROLE_ASSIGN in granted}
    assert holders == {Role.COMPANY_ADMIN}


def test_only_hr_manager_and_it_admin_can_ever_be_temporary() -> None:
    """Decision Q2: never a temporary company administrator (it could approve requests and grant roles)."""
    assert {r.value for r in ELEVATABLE_ROLES} == {"hr_manager", "it_admin"}
    assert Role.COMPANY_ADMIN not in ELEVATABLE_ROLES


def test_no_temporary_role_can_approve_requests_or_read_the_privileged_activity() -> None:
    """So a temporary role can never approve another request (or its own) or hide what was done with it."""
    for role in ELEVATABLE_ROLES:
        granted = ROLE_PERMISSIONS[role]
        assert Permission.PRIVILEGED_APPROVE not in granted
        assert Permission.AUDIT_READ_PRIVILEGED not in granted
        assert Permission.ROLE_ASSIGN not in granted


# ------------------------------------------------------------------ Phase 7: fine-grained temporary permissions
# Independent copies of the APPROVED tables (docs/adr/0017-fine-grained-privileged-access.md, Decisions B and D,
# approved 2026-12-08). Behaviour is tested in tests/unit/test_fine_grained_permissions.py.

APPROVED_HR_FAMILY = {
    "department:manage",
    "employee:read",
    "employee:create",
    "employee:update",
    "employee:suspend",
    "employee:reactivate",
    "employee:offboard",
    "employee:invite",
    "role:read",
}
APPROVED_IT_FAMILY = {"employee:read", "employee:suspend", "credential:read", "credential:reset", "role:read"}
APPROVED_NEVER_TEMPORARY = {
    "role:assign",
    "privileged:approve",
    "audit:read_privileged",
    "company:update",
    "self:activate",
    "platform:companies",
    "platform:bootstrap_admin",
}
APPROVED_COMPANIONS = {
    "employee:update": {"employee:read"},
    "employee:suspend": {"employee:read"},
    "employee:reactivate": {"employee:read"},
    "employee:offboard": {"employee:read"},
    "employee:invite": {"employee:read"},
}  # nothing for employee:create or credential:reset (ADR-0017 Decision D, Option B)


def test_the_permission_families_are_exactly_the_approved_ones() -> None:
    assert {role.value for role in PERMISSION_FAMILIES} == {"hr_manager", "it_admin"}
    assert {p.value for p in PERMISSION_FAMILIES[Role.HR_MANAGER]} == APPROVED_HR_FAMILY
    assert {p.value for p in PERMISSION_FAMILIES[Role.IT_ADMIN]} == APPROVED_IT_FAMILY


def test_the_temporary_permission_allow_list_is_exactly_the_approved_eleven() -> None:
    assert {p.value for p in ELEVATABLE_PERMISSIONS} == APPROVED_HR_FAMILY | APPROVED_IT_FAMILY
    assert len(ELEVATABLE_PERMISSIONS) == 11


def test_the_never_temporary_list_is_the_approved_one_and_none_of_it_is_on_the_allow_list() -> None:
    assert {p.value for p in NEVER_TEMPORARY} == APPROVED_NEVER_TEMPORARY
    assert not ELEVATABLE_PERMISSIONS & NEVER_TEMPORARY
    assert not ELEVATABLE_PERMISSIONS & EMPLOYEE_BASELINE


def test_the_companion_map_is_exactly_the_approved_one() -> None:
    actual = {p.value: {c.value for c in companions} for p, companions in COMPANION_PERMISSIONS.items()}
    assert actual == APPROVED_COMPANIONS
    assert Permission.EMPLOYEE_CREATE not in COMPANION_PERMISSIONS
    assert Permission.CREDENTIAL_RESET not in COMPANION_PERMISSIONS
