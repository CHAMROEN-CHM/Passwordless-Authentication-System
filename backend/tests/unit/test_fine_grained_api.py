"""Phase 7 (ADR-0017) rules that need no database: the request body, how a PERMISSION grant joins the principal,
which grant (and which exact permission) an action is attributed to, and that every route an elevatable
permission opens is classified for data exposure (plan S13).

The pure permission rules are in tests/unit/test_fine_grained_permissions.py (Stage 7.3); the database and the
API are tested against PostgreSQL in tests/integration/test_migration_0008.py and
tests/integration/test_api_fine_grained_access.py.
"""

from __future__ import annotations

import re
import typing
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import BaseModel, ValidationError

from app.api.v1.schemas import (
    AccessRequestCreate,
    AccessRequestOut,
    ElevatablePermission,
    ElevationOut,
    EmployeeOut,
    InvitationOut,
)
from app.audit.service import RequestMeta
from app.authz.dependencies import note_elevation
from app.authz.permissions import (
    COMPANION_PERMISSIONS,
    ELEVATABLE_PERMISSIONS,
    EMPLOYEE_BASELINE,
    NEVER_TEMPORARY,
    PERMISSION_FAMILIES,
    ROLE_PERMISSIONS,
    Permission,
    Role,
    permissions_for_roles,
    with_companions,
)
from app.authz.permissions import Permission as P
from app.authz.principal import Elevation, TenantPrincipal
from app.core.redaction import sanitize_details
from tests.unit.test_route_guards import _api_routes, _declared_permissions

SOON = datetime.now(UTC) + timedelta(minutes=30)
GOOD = {"duration_minutes": 60, "reason": "Onboarding two new hires, ticket HR-118"}
HR_ONLY = sorted(PERMISSION_FAMILIES[Role.HR_MANAGER] - PERMISSION_FAMILIES[Role.IT_ADMIN])
IT_ONLY = sorted(PERMISSION_FAMILIES[Role.IT_ADMIN] - PERMISSION_FAMILIES[Role.HR_MANAGER])


def _grant(*names: str, role: str | None = None, minutes: int = 30) -> Elevation:
    stored = list(names) if role is None else None
    return Elevation(uuid.uuid4(), role, datetime.now(UTC) + timedelta(minutes=minutes), minutes * 60, stored)


def _principal(standing: set[str], *grants: Elevation) -> TenantPrincipal:
    return TenantPrincipal(
        subject=uuid.uuid4(),
        employee_id=uuid.uuid4(),
        company_id=uuid.uuid4(),
        roles=frozenset(standing),
        elevations=grants,
    )


# ------------------------------------------------------------------ the request body


def test_the_schema_allow_list_is_exactly_the_elevatable_permissions() -> None:
    assert set(typing.get_args(ElevatablePermission)) == {p.value for p in ELEVATABLE_PERMISSIONS}
    field = AccessRequestCreate.model_fields["permissions"]
    assert {getattr(m, "max_length", None) for m in field.metadata} - {None} == {len(ELEVATABLE_PERMISSIONS)}


@pytest.mark.parametrize(
    "permissions",
    [
        ["employee:create", "employee:invite"],  # Alice (HR)
        ["credential:reset"],  # IT, no companion
        ["credential:read", "employee:read"],  # IT
        ["employee:read", "employee:suspend", "role:read"],  # shared: fits both families
        sorted(p.value for p in PERMISSION_FAMILIES[Role.HR_MANAGER]),  # the whole HR family
    ],
)
def test_a_well_formed_permission_request_is_accepted_as_asked(permissions) -> None:
    body = AccessRequestCreate.model_validate({**GOOD, "permissions": permissions})

    assert (body.role, body.permissions) == (None, permissions)  # the companions are the SERVER's job


def test_a_role_request_is_unchanged() -> None:
    body = AccessRequestCreate.model_validate({**GOOD, "role": "it_admin"})

    assert (body.role, body.permissions, body.duration_minutes) == ("it_admin", None, 60)


@pytest.mark.parametrize(
    "change",
    [
        {"role": "hr_manager", "permissions": ["employee:create"]},  # both
        {},  # neither
        {"role": None},
        {"permissions": None},
        {"permissions": []},
        {"permissions": ["employee:create", "employee:create"]},  # S18: refused, never repaired
        {"permissions": ["employee:fly"]},
        {"permissions": ["Employee:Create"]},
        {"permissions": ["employee:create "]},
        {"permissions": "employee:create"},
        {"permissions": {"employee:create": True}},
        {"permissions": [1]},
        {"permissions": [None]},
        {"permissions": ["employee:read"] * 12},
        {"permissions": ["employee:create"], "company_id": str(uuid.uuid4())},
        {"permissions": ["employee:create"], "employee_id": str(uuid.uuid4())},
    ],
)
def test_a_malformed_request_is_refused(change) -> None:
    with pytest.raises(ValidationError):
        AccessRequestCreate.model_validate({**GOOD, **change})


@pytest.mark.parametrize("name", sorted(p.value for p in NEVER_TEMPORARY | EMPLOYEE_BASELINE))
def test_forbidden_and_baseline_permissions_are_refused(name) -> None:
    with pytest.raises(ValidationError):
        AccessRequestCreate.model_validate({**GOOD, "permissions": [name]})


@pytest.mark.parametrize("pair", [(hr, it) for hr in HR_ONLY for it in IT_ONLY])
def test_hr_only_and_it_only_permissions_are_never_mixed(pair) -> None:
    with pytest.raises(ValidationError, match="permissions_mixed_families"):
        AccessRequestCreate.model_validate({**GOOD, "permissions": [p.value for p in pair]})


def test_the_responses_distinguish_the_two_kinds() -> None:
    now = datetime.now(UTC)
    elevation = ElevationOut(
        access_request_id=uuid.uuid4(),
        role=None,
        permissions=["employee:read"],
        expires_at=now,
        seconds_left=60,
    )
    assert elevation.role is None
    # Required, but may be null: every answer says which kind a request is, and what it gives.
    for name in ("role", "permissions", "granted_permissions"):
        assert AccessRequestOut.model_fields[name].is_required(), name
    for name in ("role", "permissions"):
        assert AccessRequestOut.model_fields[name].annotation == (
            str | None if name == "role" else list[str] | None
        )


# ------------------------------------------------------------------ the principal


def test_a_permission_grant_adds_exactly_its_stored_permissions() -> None:
    alice = _principal(set(), _grant("employee:create", "employee:invite", "employee:read"))

    added = alice.permissions - alice.standing_permissions
    assert added == {P.EMPLOYEE_CREATE, P.EMPLOYEE_INVITE, P.EMPLOYEE_READ}
    assert alice.roles == frozenset()  # R3 and every other standing-role rule never see a grant
    for denied in (P.EMPLOYEE_UPDATE, P.EMPLOYEE_SUSPEND, P.CREDENTIAL_RESET, P.ROLE_READ, P.ROLE_ASSIGN):
        assert denied not in alice.permissions, denied


def test_nothing_is_added_to_a_stored_list_while_it_runs() -> None:
    """Never expanded: a stored list WITHOUT its companion gives nothing at all (it was never approved)."""
    assert _grant("employee:invite").permissions == frozenset()
    assert _grant("employee:create").permissions == {P.EMPLOYEE_CREATE}  # create needs no companion


@pytest.mark.parametrize(
    "grant",
    [
        Elevation(uuid.uuid4(), "hr_manager", SOON, 1800, ("employee:read",)),  # both
        Elevation(uuid.uuid4(), None, SOON, 1800, None),  # neither
        Elevation(uuid.uuid4(), "company_admin", SOON, 1800),  # never temporary
        Elevation(uuid.uuid4(), "hr_app_user", SOON, 1800),
        Elevation(uuid.uuid4(), "root", SOON, 1800),  # unknown
        Elevation(uuid.uuid4(), None, SOON, 1800, ()),  # empty
        Elevation(uuid.uuid4(), None, SOON, 1800, ("employee:read", "employee:read")),
        Elevation(uuid.uuid4(), None, SOON, 1800, ("employee:read", None)),  # type: ignore[arg-type]
        Elevation(uuid.uuid4(), None, SOON, 1800, ("role:assign",)),
        Elevation(uuid.uuid4(), None, SOON, 1800, ("self:read",)),
        Elevation(uuid.uuid4(), None, SOON, 1800, ("employee:create", "credential:reset")),
        Elevation(uuid.uuid4(), None, SOON, 1800, ("employee:suspend",)),  # companion missing
        Elevation(uuid.uuid4(), None, SOON, 1800, ("employee:read", "privileged:approve")),
    ],
)
def test_a_malformed_grant_gives_nothing_and_takes_nothing_away(grant) -> None:
    carol = _principal({"it_admin"}, grant)

    assert grant.permissions == frozenset()
    assert carol.permissions == carol.standing_permissions == permissions_for_roles(["it_admin"])
    for permission in Permission:
        assert carol.elevation_for(permission) is None, permission


def test_a_malformed_grant_does_not_hide_a_good_one() -> None:
    good = _grant("credential:read")
    bob = _principal(set(), _grant("employee:suspend"), good)

    assert bob.permissions - bob.standing_permissions == {P.CREDENTIAL_READ}
    assert bob.elevation_for(P.CREDENTIAL_READ) is good


def test_an_action_is_attributed_only_to_a_grant_that_contains_it() -> None:
    role_grant = _grant(role="it_admin", minutes=10)  # soonest to end
    permission_grant = _grant("employee:create", minutes=20)
    dana = _principal({"hr_manager"}, role_grant, permission_grant)  # standing HR manager
    erin = _principal(set(), role_grant, permission_grant)

    assert dana.elevation_for(P.CREDENTIAL_RESET) is role_grant  # only the IT role gives it
    assert dana.elevation_for(P.EMPLOYEE_CREATE) is None  # the standing HR role already gives it
    assert erin.elevation_for(P.EMPLOYEE_CREATE) is permission_grant  # not the role grant: it lacks it
    assert erin.elevation_for(P.EMPLOYEE_READ) is role_grant  # only the IT role holds employee:read here
    assert erin.elevation_for(P.EMPLOYEE_INVITE) is None  # nobody gives it


# ------------------------------------------------------------------ the audit tag


def test_a_permission_grant_is_tagged_with_the_exact_permission_and_no_role() -> None:
    grant = _grant("employee:create", "employee:invite", "employee:read")

    assert grant.audit_tag(P.EMPLOYEE_INVITE) == {
        "access_request_id": str(grant.access_request_id),
        "role": None,
        "permission": "employee:invite",
    }
    with pytest.raises(ValueError, match="does not give"):
        grant.audit_tag(P.EMPLOYEE_SUSPEND)  # never attributed to what it does not contain
    with pytest.raises(ValueError, match="tagged with the permission"):
        grant.audit_tag()  # a role-less tag would not say what was allowed


def test_a_role_grant_keeps_its_phase_6_keys_and_gains_the_permission() -> None:
    grant = _grant(role="hr_manager")

    assert grant.audit_tag() == {"access_request_id": str(grant.access_request_id), "role": "hr_manager"}
    tagged = grant.audit_tag(P.EMPLOYEE_CREATE)
    assert tagged == {**grant.audit_tag(), "permission": "employee:create"}
    with pytest.raises(ValueError):
        grant.audit_tag(P.CREDENTIAL_RESET)  # not in the HR manager role


def _request() -> SimpleNamespace:
    return SimpleNamespace(state=SimpleNamespace())


def test_note_elevation_tags_the_request_with_the_checked_permission() -> None:
    grant = _grant("employee:create", "employee:invite", "employee:read")
    request = _request()

    assert note_elevation(request, _principal(set(), grant), P.EMPLOYEE_INVITE) is True  # type: ignore[arg-type]
    assert request.state.elevation == grant.audit_tag(P.EMPLOYEE_INVITE)
    meta = RequestMeta.from_request(SimpleNamespace(state=request.state, headers={}, client=None))  # type: ignore[arg-type]
    assert meta.elevation == {
        "access_request_id": str(grant.access_request_id),
        "role": None,
        "permission": "employee:invite",
    }


@pytest.mark.parametrize("permission", [P.EMPLOYEE_READ_DIRECTORY, P.EMPLOYEE_SUSPEND, P.ROLE_ASSIGN])
def test_note_elevation_leaves_untagged_what_the_grant_does_not_allow_alone(permission) -> None:
    request = _request()
    principal = _principal(set(), _grant("employee:create"))

    assert note_elevation(request, principal, permission) is False  # type: ignore[arg-type]
    assert not hasattr(request.state, "elevation")


def test_the_tag_survives_audit_sanitising_with_its_null_role() -> None:
    tag = _grant("credential:reset").audit_tag(P.CREDENTIAL_RESET)

    assert sanitize_details(dict(tag)) == tag  # no key is redacted ("permission" is not a sensitive name)


# ------------------------------------------------------------------ S13: what each elevatable route reveals

# Every /api/v1 route whose required permission can be held TEMPORARILY, with what its answer reveals. A route
# that returns an employee's full record or an invitation must need a permission that brings `employee:read`
# along (a companion) - otherwise a write grant would be a hidden read. POST /employees is the documented
# exception (ADR-0017 Decision D): it returns only the record it has just created.
ELEVATABLE_ROUTES: dict[tuple[str, str], str] = {
    ("POST", "/api/v1/departments"): "the department just created",
    ("PATCH", "/api/v1/departments/{department_id}"): "the department changed",
    ("DELETE", "/api/v1/departments/{department_id}"): "nothing",
    ("POST", "/api/v1/employees"): "the employee just created (documented exception)",
    ("PATCH", "/api/v1/employees/{employee_id}"): "a full employee record",
    ("POST", "/api/v1/employees/{employee_id}/suspend"): "a full employee record",
    ("POST", "/api/v1/employees/{employee_id}/reactivate"): "a full employee record",
    ("POST", "/api/v1/employees/{employee_id}/offboard"): "a full employee record",
    ("GET", "/api/v1/employees/{employee_id}/roles"): "an employee's roles",
    ("POST", "/api/v1/employees/{employee_id}/invitations"): "invitation metadata",
    ("GET", "/api/v1/employees/{employee_id}/invitations"): "invitation metadata",
    ("DELETE", "/api/v1/employees/{employee_id}/invitations/{invitation_id}"): "invitation metadata",
    ("GET", "/api/v1/employees/{employee_id}/passkeys"): "passkey metadata",
    ("POST", "/api/v1/employees/{employee_id}/passkeys/reset"): "the reset's result, no personal data",
}
RECORD_MODELS = (EmployeeOut, InvitationOut)


def _models(annotation) -> set[type]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return {annotation}
    return set().union(*(_models(arg) for arg in typing.get_args(annotation)))


def _elevatable_routes() -> dict[tuple[str, str], tuple[Permission, set[type]]]:
    found = {}
    for route in _api_routes():
        permissions = _declared_permissions(route.dependant)
        if route.path.startswith("/api/v1") and permissions and permissions[0] in ELEVATABLE_PERMISSIONS:
            for method in route.methods:
                found[(method, route.path)] = (permissions[0], _models(route.response_model))
    return found


def test_every_route_an_elevatable_permission_opens_is_classified() -> None:
    assert set(_elevatable_routes()) == set(ELEVATABLE_ROUTES)


@pytest.mark.parametrize("route", sorted(ELEVATABLE_ROUTES))
def test_no_write_grant_is_a_hidden_read(route) -> None:
    permission, models = _elevatable_routes()[route]
    reveals_records = any(issubclass(m, RECORD_MODELS) for m in models)

    if reveals_records and route != ("POST", "/api/v1/employees"):
        assert P.EMPLOYEE_READ in with_companions({permission}), route


# ------------------------------------------------------------------ the portal's copy (display only) stays in step

PORTAL_TYPES = Path(__file__).resolve().parents[3] / "frontend" / "src" / "api" / "types.ts"


def _portal_block(source: str, start: str) -> str:
    begin = source.index(start)
    return source[
        begin : source.index("\n}", begin) if start.endswith("{\n") else source.index("] as const", begin)
    ]


def test_the_portal_offers_exactly_the_backends_permissions_families_and_companions() -> None:
    """The portal only DISPLAYS these (the backend decides), but a stale copy would offer a refused permission or
    hide a companion the approver will see. frontend/src/api/types.ts must match app.authz.permissions."""
    if not PORTAL_TYPES.is_file():
        pytest.skip("the portal source is not in this checkout")
    source = PORTAL_TYPES.read_text(encoding="utf-8")
    names = re.compile(r"'([a-z_]+:[a-z_]+)'")

    offered = names.findall(_portal_block(source, "export const ELEVATABLE_PERMISSIONS = ["))
    assert sorted(offered) == offered == sorted(p.value for p in ELEVATABLE_PERMISSIONS)

    families = _portal_block(
        source,
        "export const PERMISSION_FAMILIES: Readonly<Record<TemporaryRole, readonly ElevatablePermission[]>> = {\n",
    )
    for role in (Role.HR_MANAGER, Role.IT_ADMIN):
        line = re.search(rf"{role.value}: \[(.*?)\]", families, re.DOTALL)
        assert line is not None, role
        assert set(names.findall(line.group(1))) == {p.value for p in PERMISSION_FAMILIES[role]}, role

    companions = _portal_block(
        source,
        "export const COMPANION_PERMISSIONS: Readonly<Partial<Record<ElevatablePermission, readonly ElevatablePermission[]>>> = {\n",
    )
    portal = {
        m.group(1): set(names.findall(m.group(2)))
        for m in re.finditer(r"'([a-z_]+:[a-z_]+)': \[(.*?)\]", companions)
    }
    assert portal == {p.value: {c.value for c in needed} for p, needed in COMPANION_PERMISSIONS.items()}


# ------------------------------------------------------------------ Stage 7.6: the permission-aware admin console

PORTAL_CONSOLE = Path(__file__).resolve().parents[3] / "frontend" / "src" / "admin" / "employees.ts"

# What the console calls for each of its rights (frontend/src/api/endpoints.ts), as the backend routes are declared.
CONSOLE_RIGHT_ROUTES: dict[str, list[tuple[str, str]]] = {
    "canCreate": [("POST", "/api/v1/employees")],
    "canInvite": [
        ("GET", "/api/v1/employees/{employee_id}/invitations"),
        ("POST", "/api/v1/employees/{employee_id}/invitations"),
        ("DELETE", "/api/v1/employees/{employee_id}/invitations/{invitation_id}"),
    ],
    "canReadRoles": [("GET", "/api/v1/employees/{employee_id}/roles")],
    "canAssignRoles": [
        ("PUT", "/api/v1/employees/{employee_id}/roles/{role}"),
        ("DELETE", "/api/v1/employees/{employee_id}/roles/{role}"),
    ],
}


def _portal_console() -> str:
    if not PORTAL_CONSOLE.is_file():
        pytest.skip("the portal source is not in this checkout")
    return PORTAL_CONSOLE.read_text(encoding="utf-8")


def _portal_list(source: str, name: str) -> list[str]:
    block = re.search(rf"export const {name}: readonly string\[\] = \[(.*?)\]", source, re.DOTALL)
    assert block is not None, name
    return re.findall(r"'([a-z_:]+)'", block.group(1))


def test_the_console_link_opens_for_exactly_the_standing_roles_it_opened_for_before() -> None:
    """Stage 7.6: the link and the page open for CONSOLE_PERMISSIONS (each unlocks a console function). They are real
    permissions, and the standing roles that hold one are exactly CONSOLE_ROLES - the Phase 5 rule, unchanged."""
    source = _portal_console()
    console_permissions = _portal_list(source, "CONSOLE_PERMISSIONS")
    assert console_permissions == [P.EMPLOYEE_READ.value, P.EMPLOYEE_CREATE.value]
    holders = {
        role.value
        for role, held in ROLE_PERMISSIONS.items()
        if {p.value for p in held} & set(console_permissions)
    }
    assert sorted(_portal_list(source, "CONSOLE_ROLES")) == sorted(holders)
    assert holders == {"company_admin", "hr_manager", "it_admin"}
    # Each of the two can be held temporarily; neither is ever only a companion of something the console lacks.
    assert {P.EMPLOYEE_READ, P.EMPLOYEE_CREATE} <= ELEVATABLE_PERMISSIONS
    # Creating needs no read, so a create-only grant exists: the console must open with employee:create alone.
    assert P.EMPLOYEE_CREATE not in COMPANION_PERMISSIONS


def test_each_console_right_is_the_permission_its_routes_declare() -> None:
    """Stage 7.6 uses the EXISTING route-to-permission map: each right the portal derives from /me is exactly the
    permission the backend route behind that button declares (the backend still checks it on every request)."""
    source = _portal_console()
    rights = dict(re.findall(r"(can[A-Za-z]+): has\('([a-z_:]+)'\)", source))
    assert set(rights) == {"canRead", "canCreate", "canInvite", "canReadRoles", "canAssignRoles"}

    declared = {
        (method, route.path): _declared_permissions(route.dependant)
        for route in _api_routes()
        for method in route.methods
    }
    for right, routes in CONSOLE_RIGHT_ROUTES.items():
        for route in routes:
            assert declared[route] == [P(rights[right])], (right, route)

    # The list and a single employee are open to everyone's directory view; the FULL record the console shows needs
    # employee:read, checked inside the handler (routes.list_employees / get_employee) - the portal's canRead.
    assert declared[("GET", "/api/v1/employees")] == [P.EMPLOYEE_READ_DIRECTORY]
    assert declared[("GET", "/api/v1/employees/{employee_id}")] == [P.EMPLOYEE_READ_DIRECTORY]
    assert rights["canRead"] == P.EMPLOYEE_READ.value


@pytest.mark.parametrize(
    ("route", "permission"),
    [
        (("PATCH", "/api/v1/employees/{employee_id}"), P.EMPLOYEE_UPDATE),
        (("POST", "/api/v1/employees/{employee_id}/suspend"), P.EMPLOYEE_SUSPEND),
        (("POST", "/api/v1/employees/{employee_id}/reactivate"), P.EMPLOYEE_REACTIVATE),
        (("POST", "/api/v1/employees/{employee_id}/offboard"), P.EMPLOYEE_OFFBOARD),
    ],
)
def test_update_suspend_reactivate_and_offboard_each_keep_their_own_permission(route, permission) -> None:
    """The console offers none of these (no button); the API still guards each with exactly its own permission."""
    declared = {
        (method, r.path): _declared_permissions(r.dependant) for r in _api_routes() for method in r.methods
    }
    assert declared[route] == [permission]
