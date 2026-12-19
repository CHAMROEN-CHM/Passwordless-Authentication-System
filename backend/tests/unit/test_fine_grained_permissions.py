"""Phase 7 (ADR-0017): fine-grained temporary permissions - the rules that need no database.

What a permission REQUEST may contain (allow-list, one family, no duplicates, no unknown names), which
companions the server adds, what a STORED grant gives (fail closed, never expanded), and how the principal
combines standing roles with Phase 6 role grants and Phase 7 permission grants - including which grant an
action is attributed to. The approved tables themselves are pinned in tests/unit/test_permissions.py.
"""

from __future__ import annotations

import itertools
import logging
import uuid
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta

import pytest

from app.authz.permissions import (
    COMPANION_PERMISSIONS,
    DUPLICATE,
    ELEVATABLE_PERMISSIONS,
    ELEVATABLE_ROLES,
    EMPLOYEE_BASELINE,
    EMPTY,
    MIXED_FAMILIES,
    NEVER_TEMPORARY,
    NOT_A_LIST,
    NOT_ELEVATABLE,
    PERMISSION_FAMILIES,
    ROLE_PERMISSIONS,
    UNKNOWN,
    PermissionRequestError,
    Role,
    final_permission_grant,
    grant_permissions,
    permissions_for_roles,
    with_companions,
)
from app.authz.permissions import Permission as P
from app.authz.principal import Elevation, TenantPrincipal

HR = PERMISSION_FAMILIES[Role.HR_MANAGER]
IT = PERMISSION_FAMILIES[Role.IT_ADMIN]
HR_ONLY = sorted(HR - IT)
IT_ONLY = sorted(IT - HR)
SOON = datetime.now(UTC) + timedelta(minutes=30)
ALL_ROLE_NAMES = sorted(role.value for role in Role)
STANDING_COMBINATIONS = [
    frozenset(combination)
    for size in range(len(ALL_ROLE_NAMES) + 1)
    for combination in itertools.combinations(ALL_ROLE_NAMES, size)
]


def role_grant(role: str) -> Elevation:
    return Elevation(uuid.uuid4(), role, SOON, 1800)  # positional, exactly as _running_elevations builds it


def permission_grant(*names: str) -> Elevation:
    return Elevation(uuid.uuid4(), None, SOON, 1800, stored_permissions=names)


def principal(standing: set[str] | frozenset[str], *grants: Elevation) -> TenantPrincipal:
    return TenantPrincipal(
        subject=uuid.uuid4(),
        employee_id=uuid.uuid4(),
        company_id=uuid.uuid4(),
        roles=frozenset(standing),
        elevations=grants,
    )


def refusal(requested: object) -> str:
    with pytest.raises(PermissionRequestError) as error:
        final_permission_grant(requested)  # type: ignore[arg-type]
    return error.value.code


def subsets(family: frozenset[P]):
    members = sorted(family)
    for size in range(1, len(members) + 1):
        yield from itertools.combinations(members, size)


# ------------------------------------------------------------------ 1-4: the allow-list


def test_the_hr_family_is_exactly_the_hr_manager_role() -> None:
    assert HR == ROLE_PERMISSIONS[Role.HR_MANAGER]
    assert len(HR) == 9


def test_the_it_family_is_exactly_the_it_admin_role() -> None:
    assert IT == ROLE_PERMISSIONS[Role.IT_ADMIN]
    assert len(IT) == 5


def test_the_allow_list_is_both_families_and_never_more_than_the_temporary_roles() -> None:
    temporary_roles = frozenset().union(*(ROLE_PERMISSIONS[role] for role in ELEVATABLE_ROLES))
    assert set(PERMISSION_FAMILIES) == ELEVATABLE_ROLES
    assert ELEVATABLE_PERMISSIONS == HR | IT == temporary_roles  # today the extra guards subtract nothing


def test_the_rule_tables_cannot_be_changed_at_run_time() -> None:
    with pytest.raises(TypeError):
        PERMISSION_FAMILIES[Role.COMPANY_ADMIN] = frozenset(P)  # type: ignore[index]
    with pytest.raises(TypeError):
        COMPANION_PERMISSIONS[P.EMPLOYEE_CREATE] = frozenset()  # type: ignore[index]


@pytest.mark.parametrize("permission", sorted(set(P) - ELEVATABLE_PERMISSIONS))
def test_a_permission_outside_the_allow_list_is_refused(permission: P) -> None:
    assert refusal([permission.value]) == NOT_ELEVATABLE
    assert grant_permissions(None, [permission.value]) == frozenset()


def test_the_forbidden_permissions_are_never_elevatable_and_spoil_a_whole_request() -> None:
    for forbidden in NEVER_TEMPORARY:
        assert forbidden not in ELEVATABLE_PERMISSIONS
        assert refusal(["employee:create", forbidden.value]) == NOT_ELEVATABLE  # not quietly dropped
    for baseline in EMPLOYEE_BASELINE:  # everyone already holds these
        assert refusal([baseline.value]) == NOT_ELEVATABLE


# ------------------------------------------------------------------ 5-7: one family per request


@pytest.mark.parametrize("permission", sorted(HR))
def test_every_hr_permission_can_be_requested(permission: P) -> None:
    final = final_permission_grant([permission.value])
    assert permission in final and final <= HR and final == with_companions({permission})


@pytest.mark.parametrize("permission", sorted(IT))
def test_every_it_permission_can_be_requested(permission: P) -> None:
    final = final_permission_grant([permission.value])
    assert permission in final and final <= IT and final == with_companions({permission})


def test_a_whole_family_can_be_requested() -> None:
    assert final_permission_grant(sorted(HR)) == HR
    assert final_permission_grant(sorted(IT)) == IT


@pytest.mark.parametrize(("hr_only", "it_only"), list(itertools.product(HR_ONLY, IT_ONLY)))
def test_hr_only_and_it_only_permissions_are_never_mixed(hr_only: P, it_only: P) -> None:
    assert refusal([hr_only.value, it_only.value]) == MIXED_FAMILIES
    assert grant_permissions(None, sorted({hr_only.value, it_only.value, "employee:read"})) == frozenset()


# ------------------------------------------------------------------ 8-9: unknown names and duplicates


@pytest.mark.parametrize(
    "requested",
    [
        ["employee:delete"],
        ["EMPLOYEE:READ"],
        [" employee:read"],
        ["employee:read "],
        [""],
        ["hr_manager"],  # a role name is not a permission
        ["employee:create", "employee:nope"],  # one unknown name spoils the request
        [1],
        [None],
        [b"employee:read"],
    ],
)
def test_an_unknown_name_is_refused_not_dropped(requested: list[object]) -> None:
    assert refusal(requested) == UNKNOWN


@pytest.mark.parametrize("requested", ["employee:read", b"employee:read", None, 42])
def test_only_a_list_of_names_is_accepted(requested: object) -> None:
    assert refusal(requested) == NOT_A_LIST


def test_an_empty_request_is_refused() -> None:
    assert refusal([]) == EMPTY
    assert refusal(()) == EMPTY


@pytest.mark.parametrize(
    "requested",
    [
        ["employee:create", "employee:create"],
        ["employee:invite", "employee:read", "employee:read"],
        ["employee:read", P.EMPLOYEE_READ],  # the same permission written two ways
        ["credential:reset"] * 3,
    ],
)
def test_a_duplicate_is_refused_not_removed(requested: list[str]) -> None:
    assert refusal(requested) == DUPLICATE


# ------------------------------------------------------------------ 10-12: companions


@pytest.mark.parametrize("permission", sorted(COMPANION_PERMISSIONS))
def test_each_approved_companion_is_added(permission: P) -> None:
    assert final_permission_grant([permission.value]) == {permission, P.EMPLOYEE_READ}


def test_employee_create_gets_no_companion() -> None:
    assert final_permission_grant(["employee:create"]) == {P.EMPLOYEE_CREATE}


def test_credential_reset_gets_no_companion() -> None:
    assert final_permission_grant(["credential:reset"]) == {P.CREDENTIAL_RESET}


def test_alices_onboarding_request_becomes_exactly_three_permissions() -> None:
    final = final_permission_grant(["employee:create", "employee:invite"])
    assert final == {P.EMPLOYEE_CREATE, P.EMPLOYEE_INVITE, P.EMPLOYEE_READ}


def test_naming_a_companion_yourself_is_allowed() -> None:
    assert final_permission_grant(["employee:invite", "employee:read"]) == {
        P.EMPLOYEE_INVITE,
        P.EMPLOYEE_READ,
    }


def test_every_subset_of_a_family_gets_exactly_its_companions_and_stays_in_the_family() -> None:
    for family in PERMISSION_FAMILIES.values():
        for subset in subsets(family):
            final = final_permission_grant([p.value for p in subset])
            assert final == with_companions(subset)
            assert final <= family


# ------------------------------------------------------------------ 13: a stored grant is never expanded


@pytest.mark.parametrize("permission", sorted(COMPANION_PERMISSIONS))
def test_a_stored_grant_missing_its_companion_gives_nothing(permission: P) -> None:
    assert grant_permissions(None, [permission.value]) == frozenset()
    grant = permission_grant(permission.value)
    bob = principal(set(), grant)
    assert grant.permissions == frozenset()
    assert bob.permissions == bob.standing_permissions
    assert bob.elevation_for(permission) is None


def test_a_stored_grant_gives_exactly_its_list_or_nothing_never_more() -> None:
    for family in PERMISSION_FAMILIES.values():
        for subset in subsets(family):
            stored = frozenset(subset)
            complete = with_companions(stored) == stored
            assert grant_permissions(None, [p.value for p in subset]) == (stored if complete else frozenset())


def test_a_permission_counts_only_if_the_grant_explicitly_gives_it() -> None:
    alice = principal(set(), permission_grant("employee:create"))
    assert alice.permissions == EMPLOYEE_BASELINE | {P.EMPLOYEE_CREATE}
    assert P.EMPLOYEE_READ not in alice.permissions  # no companion appears at authorization time
    assert alice.elevation_for(P.EMPLOYEE_READ) is None


# ------------------------------------------------------------------ 14-16: Phase 6 compatibility


@pytest.mark.parametrize("role", sorted(ELEVATABLE_ROLES))
def test_a_role_grant_gives_exactly_what_it_gave_in_phase_6(role: Role) -> None:
    assert grant_permissions(role.value, None) == ROLE_PERMISSIONS[role]
    assert role_grant(role.value).permissions == ROLE_PERMISSIONS[role]
    for standing in STANDING_COMBINATIONS:
        person = principal(standing, role_grant(role.value))
        assert person.permissions == permissions_for_roles(standing | {role.value})  # the Phase 6 formula


@pytest.mark.parametrize(("standing", "temporary"), [("it_admin", "hr_manager"), ("hr_manager", "it_admin")])
def test_cross_family_role_grants_still_work_in_both_directions(standing: str, temporary: str) -> None:
    person = principal({standing}, role_grant(temporary))
    grant = person.elevations[0]
    assert person.permissions == permissions_for_roles([standing, temporary])
    assert {P.EMPLOYEE_INVITE, P.CREDENTIAL_RESET} <= person.permissions  # the approved Phase 6 exception
    for permission in ROLE_PERMISSIONS[Role(temporary)] - ROLE_PERMISSIONS[Role(standing)]:
        assert person.elevation_for(permission) is grant
    for permission in ROLE_PERMISSIONS[Role(standing)]:
        assert person.elevation_for(permission) is None  # the standing role allows it


def test_a_permission_request_does_not_depend_on_who_asks() -> None:
    """final_permission_grant takes no requester: a permanent IT administrator may ask for HR permissions and a
    permanent HR manager for IT ones, as Phase 6 allows for roles - but only ever a subset of ONE role."""
    carol = principal({"it_admin"}, permission_grant("employee:invite", "employee:read"))
    assert carol.elevation_for(P.EMPLOYEE_INVITE) is carol.elevations[0]
    assert carol.elevation_for(P.EMPLOYEE_READ) is None  # her standing it_admin already allows it
    dave = principal({"hr_manager"}, permission_grant("credential:reset"))
    assert dave.elevation_for(P.CREDENTIAL_RESET) is dave.elevations[0]


@pytest.mark.parametrize(
    "standing", STANDING_COMBINATIONS, ids=lambda roles: "+".join(sorted(roles)) or "none"
)
def test_no_grant_ever_reduces_standing_permissions(standing: frozenset[str]) -> None:
    expected = permissions_for_roles(standing)
    assert principal(standing).permissions == expected
    for grant in (
        role_grant("hr_manager"),
        role_grant("it_admin"),
        role_grant("company_admin"),  # can never be temporary: gives nothing, takes nothing
        permission_grant("employee:create"),
        permission_grant("employee:update"),  # malformed (companion missing): gives nothing, takes nothing
    ):
        person = principal(standing, grant)
        assert person.standing_permissions == expected
        assert person.permissions >= expected


# ------------------------------------------------------------------ 17: malformed stored grants give nothing

MALFORMED = [
    pytest.param("hr_manager", ("employee:create",), id="role-and-permissions"),
    pytest.param(None, None, id="neither"),
    pytest.param("company_admin", None, id="company-admin-role"),
    pytest.param("hr_app_user", None, id="hr-app-user-role"),
    pytest.param("superuser", None, id="unknown-role"),
    pytest.param("", None, id="empty-role"),
    pytest.param(None, (), id="empty-list"),
    pytest.param(None, ("employee:nope",), id="unknown-permission"),
    pytest.param(None, ("EMPLOYEE:READ",), id="wrong-case"),
    pytest.param(None, ("role:assign",), id="forbidden-permission"),
    pytest.param(None, ("self:read",), id="baseline-permission"),
    pytest.param(None, ("employee:create", "credential:reset"), id="mixed-families"),
    pytest.param(None, ("employee:read", "employee:read"), id="duplicate"),
    pytest.param(None, ("employee:invite",), id="missing-companion"),
    pytest.param(None, "employee:read", id="a-string-not-a-list"),
    pytest.param(None, (None,), id="null-entry"),
]


@pytest.mark.parametrize(("role", "stored"), MALFORMED)
def test_a_malformed_grant_gives_nothing(role, stored, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="app.authz.permissions"):
        assert grant_permissions(role, stored) == frozenset()
    assert "cannot count" in caplog.text  # visible to operators, never silent

    grant = Elevation(uuid.uuid4(), role, SOON, 1800, stored_permissions=stored)
    bob = principal(set(), grant)
    assert grant.permissions == frozenset()
    assert bob.permissions == bob.standing_permissions == EMPLOYEE_BASELINE
    assert all(bob.elevation_for(permission) is None for permission in P)


def test_a_stored_string_is_recognised_as_not_a_list(caplog: pytest.LogCaptureFixture) -> None:
    """A text value where a list belongs is refused as such - not split into characters by accident."""
    with caplog.at_level(logging.WARNING, logger="app.authz.permissions"):
        assert grant_permissions(None, "employee:read") == frozenset()
    assert NOT_A_LIST in caplog.text


# ------------------------------------------------------------------ 18: exact attribution (audit provenance)


def test_an_action_is_attributed_to_the_exact_grant_and_permission() -> None:
    alice = principal(set(), permission_grant("employee:create", "employee:invite", "employee:read"))
    grant = alice.elevations[0]

    assert alice.permissions == EMPLOYEE_BASELINE | {P.EMPLOYEE_CREATE, P.EMPLOYEE_INVITE, P.EMPLOYEE_READ}
    assert alice.elevation_for(P.EMPLOYEE_CREATE) is grant
    assert alice.elevation_for(P.EMPLOYEE_SUSPEND) is None  # not in her grant: the route denies first
    assert grant.audit_tag(P.EMPLOYEE_CREATE) == {
        "access_request_id": str(grant.access_request_id),
        "role": None,
        "permission": "employee:create",
    }


def test_a_permission_grant_is_never_tagged_without_its_permission_or_with_another() -> None:
    grant = permission_grant("employee:create")
    with pytest.raises(ValueError, match="tagged with the permission"):
        grant.audit_tag()
    with pytest.raises(ValueError, match="does not give"):
        grant.audit_tag(P.EMPLOYEE_SUSPEND)


def test_a_role_grant_keeps_its_phase_6_tag_and_can_also_name_the_permission() -> None:
    grant = role_grant("it_admin")
    request_id = str(grant.access_request_id)
    assert grant.audit_tag() == {"access_request_id": request_id, "role": "it_admin"}  # unchanged
    assert grant.audit_tag(P.CREDENTIAL_RESET) == {
        "access_request_id": request_id,
        "role": "it_admin",
        "permission": "credential:reset",
    }
    with pytest.raises(ValueError, match="does not give"):
        grant.audit_tag(P.EMPLOYEE_CREATE)


def test_with_several_grants_each_action_names_the_grant_that_gives_it() -> None:
    reset = permission_grant("credential:reset")
    onboarding = permission_grant("employee:create", "employee:invite", "employee:read")
    eve = principal(set(), reset, onboarding)
    assert eve.elevation_for(P.CREDENTIAL_RESET) is reset
    assert eve.elevation_for(P.EMPLOYEE_INVITE) is onboarding
    assert eve.elevation_for(P.EMPLOYEE_READ) is onboarding  # only this grant gives it

    it_role = role_grant("it_admin")
    frank = principal(set(), it_role, onboarding)
    assert frank.elevation_for(P.EMPLOYEE_READ) is it_role  # both give it: the first (soonest to end)
    assert frank.elevation_for(P.EMPLOYEE_CREATE) is onboarding
    assert frank.elevation_for(P.CREDENTIAL_RESET) is it_role


def test_the_phase_6_constructor_still_works_and_a_grant_cannot_be_widened_later() -> None:
    grant = Elevation(uuid.uuid4(), "hr_manager", SOON, 60)
    assert grant.stored_permissions is None
    assert grant.permissions == ROLE_PERMISSIONS[Role.HR_MANAGER]

    from_driver = Elevation(uuid.uuid4(), None, SOON, 60, stored_permissions=["employee:create"])  # type: ignore[arg-type]
    assert from_driver.stored_permissions == ("employee:create",)  # a driver's list is kept as a tuple
    assert from_driver.permissions == {P.EMPLOYEE_CREATE}
    assert isinstance(hash(from_driver), int)  # still hashable, like every frozen part of the principal

    with pytest.raises(FrozenInstanceError):
        grant.permissions = frozenset(P)  # type: ignore[misc]
