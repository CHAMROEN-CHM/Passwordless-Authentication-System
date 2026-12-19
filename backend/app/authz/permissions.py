"""The ONLY place that decides which role may do what (ADR-0011, docs/phase-2-design.md section 5).

Who HOLDS a role lives in the database and is read on every request: standing roles in employee_roles and,
since Phase 6, temporary ones in approved privileged_access_requests whose time (database clock) is not over.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from enum import StrEnum
from types import MappingProxyType

logger = logging.getLogger(__name__)


class Permission(StrEnum):
    PLATFORM_COMPANIES = "platform:companies"
    PLATFORM_BOOTSTRAP_ADMIN = "platform:bootstrap_admin"
    SELF_READ = "self:read"
    # Step 3.5: finish your OWN onboarding (POST /activation). Held by NO role and not in the baseline:
    # only the onboarding principal (app/authz/principal.py) carries it, and it carries nothing else.
    SELF_ACTIVATE = "self:activate"
    COMPANY_READ = "company:read"
    COMPANY_UPDATE = "company:update"
    DEPARTMENT_READ = "department:read"
    DEPARTMENT_MANAGE = "department:manage"
    EMPLOYEE_READ_DIRECTORY = "employee:read_directory"
    EMPLOYEE_READ = "employee:read"
    EMPLOYEE_CREATE = "employee:create"
    EMPLOYEE_UPDATE = "employee:update"
    EMPLOYEE_SUSPEND = "employee:suspend"
    EMPLOYEE_REACTIVATE = "employee:reactivate"
    EMPLOYEE_OFFBOARD = "employee:offboard"
    # Phase 3 (decision D11): create, list, resend and revoke onboarding invitations.
    EMPLOYEE_INVITE = "employee:invite"
    # Phase 3.7 (decision D11): passkey METADATA of your company's employees, and the audited IT reset.
    CREDENTIAL_READ = "credential:read"
    CREDENTIAL_RESET = "credential:reset"
    # Phase 3.7 (self-service option 1): sync and remove your OWN passkeys (listing them is self:read).
    SELF_MANAGE_PASSKEYS = "self:manage_passkeys"
    ROLE_READ = "role:read"
    ROLE_ASSIGN = "role:assign"
    # Phase 6 (ADR-0009, basic PAM): ask for a TEMPORARY role, and see / withdraw / end your OWN requests.
    PRIVILEGED_REQUEST = "privileged:request"
    # Phase 6: see the company's requests, approve (with a fresh passkey sign-in), reject and revoke them.
    PRIVILEGED_APPROVE = "privileged:approve"
    # Phase 6 (E6): the company's privileged-activity list (read-only) - nothing else of the audit log.
    AUDIT_READ_PRIVILEGED = "audit:read_privileged"


class Role(StrEnum):
    """Roles stored in employee_roles. "employee" is implicit for every active employee."""

    COMPANY_ADMIN = "company_admin"
    HR_MANAGER = "hr_manager"
    IT_ADMIN = "it_admin"
    # Phase 5 (decision D1): "may use the HR application". It grants NO AccessHub API permission (empty set
    # below); AccessHub mirrors it to the Keycloak client role `hr-app:user`, which the HR application checks.
    # Only a company admin can grant or revoke it (role:assign, D2), and only for an ACTIVE employee (R5, D3).
    HR_APP_USER = "hr_app_user"


P = Permission

# Every active employee, whatever their roles.
EMPLOYEE_BASELINE = frozenset(
    {
        P.SELF_READ,
        P.SELF_MANAGE_PASSKEYS,
        P.COMPANY_READ,
        P.DEPARTMENT_READ,
        P.EMPLOYEE_READ_DIRECTORY,
        P.PRIVILEGED_REQUEST,
    }
)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.COMPANY_ADMIN: frozenset(
        {
            P.COMPANY_UPDATE,
            P.DEPARTMENT_MANAGE,
            P.EMPLOYEE_READ,
            P.EMPLOYEE_CREATE,
            P.EMPLOYEE_UPDATE,
            P.EMPLOYEE_SUSPEND,
            P.EMPLOYEE_REACTIVATE,
            P.EMPLOYEE_OFFBOARD,
            P.EMPLOYEE_INVITE,
            P.CREDENTIAL_READ,
            P.CREDENTIAL_RESET,
            P.ROLE_READ,
            P.ROLE_ASSIGN,
            P.PRIVILEGED_APPROVE,
            P.AUDIT_READ_PRIVILEGED,
        }
    ),
    # Owns the employee lifecycle (including onboarding invitations), but cannot grant roles.
    Role.HR_MANAGER: frozenset(
        {
            P.DEPARTMENT_MANAGE,
            P.EMPLOYEE_READ,
            P.EMPLOYEE_CREATE,
            P.EMPLOYEE_UPDATE,
            P.EMPLOYEE_SUSPEND,
            P.EMPLOYEE_REACTIVATE,
            P.EMPLOYEE_OFFBOARD,
            P.EMPLOYEE_INVITE,
            P.ROLE_READ,
        }
    ),
    # Can lock an account fast during an incident; HR or the company admin decides when it returns.
    # Handles credentials (D11: passkey metadata and the audited reset) but cannot invite anyone
    # (separation of duties): whoever handles credentials does not onboard - a reset re-invites by itself.
    Role.IT_ADMIN: frozenset(
        {P.EMPLOYEE_READ, P.EMPLOYEE_SUSPEND, P.CREDENTIAL_READ, P.CREDENTIAL_RESET, P.ROLE_READ}
    ),
    # Application access only (D1): the holder keeps exactly the employee baseline in AccessHub.
    Role.HR_APP_USER: frozenset(),
}

# Phase 6 (decision Q2): the ONLY roles that can be held temporarily, after another person's approval. Never
# company_admin: a temporary administrator could approve requests, grant roles and change the R4 count. The
# database refuses any other role too (migration 0007), and the principal ignores one if it ever appeared.
ELEVATABLE_ROLES = frozenset({Role.HR_MANAGER, Role.IT_ADMIN})

# Runs the service; manages companies only - no access to any company's employee data.
PLATFORM_ADMIN_PERMISSIONS = frozenset({P.SELF_READ, P.PLATFORM_COMPANIES, P.PLATFORM_BOOTSTRAP_ADMIN})


def permissions_for_roles(roles: Iterable[str]) -> frozenset[Permission]:
    granted = set(EMPLOYEE_BASELINE)
    for name in roles:
        try:
            granted |= ROLE_PERMISSIONS[Role(name)]
        except ValueError:  # unknown role name: grant nothing for it (fail closed)
            logger.warning("Ignoring unknown role %r", name)
    return frozenset(granted)


# =========================================================================== Phase 7: fine-grained grants
# ADR-0017 (docs/adr/0017-fine-grained-privileged-access.md) and docs/phase-7-plan.md section 4. A temporary
# grant is either a whole role (Phase 6) or a list of permissions (Phase 7). Nothing below is typed twice: the
# families ARE the temporary roles' permission sets, so the allow-list can never grow beyond what a Phase 6
# temporary role could already give.

# Decision C: a permission request must fit inside ONE family - never HR-only and IT-only permissions mixed.
PERMISSION_FAMILIES: Mapping[Role, frozenset[Permission]] = MappingProxyType(
    {role: ROLE_PERMISSIONS[role] for role in sorted(ELEVATABLE_ROLES)}
)

# Decision B: never temporary, whatever a role mapping may say one day. Subtracted below as a second guard;
# tests/unit/test_fine_grained_permissions.py proves that today the subtraction removes nothing.
NEVER_TEMPORARY = frozenset(
    {
        P.ROLE_ASSIGN,
        P.PRIVILEGED_APPROVE,
        P.AUDIT_READ_PRIVILEGED,
        P.COMPANY_UPDATE,
        P.SELF_ACTIVATE,
        P.PLATFORM_COMPANIES,
        P.PLATFORM_BOOTSTRAP_ADMIN,
    }
)

# Decision B: the ONLY permissions a permission request may name. Every employee already holds the baseline.
ELEVATABLE_PERMISSIONS: frozenset[Permission] = (
    frozenset().union(*PERMISSION_FAMILIES.values()) - NEVER_TEMPORARY - EMPLOYEE_BASELINE
)

# Decision D: what a write needs so that it can never be used as a hidden read (its route returns the record).
# No entry for employee:create (it returns only the row just created) or credential:reset (its answer holds no
# personal data; ADR-0017 Decision D, Option B - least privilege).
COMPANION_PERMISSIONS: Mapping[Permission, frozenset[Permission]] = MappingProxyType(
    {
        P.EMPLOYEE_UPDATE: frozenset({P.EMPLOYEE_READ}),
        P.EMPLOYEE_SUSPEND: frozenset({P.EMPLOYEE_READ}),
        P.EMPLOYEE_REACTIVATE: frozenset({P.EMPLOYEE_READ}),
        P.EMPLOYEE_OFFBOARD: frozenset({P.EMPLOYEE_READ}),
        P.EMPLOYEE_INVITE: frozenset({P.EMPLOYEE_READ}),
    }
)

# Why a permission list can never be granted (the API will answer each with 422, Stage 7.5).
NOT_A_LIST = "permissions_not_a_list"
EMPTY = "permissions_empty"
UNKNOWN = "permission_unknown"
DUPLICATE = "permissions_duplicate"
NOT_ELEVATABLE = "permission_not_elevatable"
MIXED_FAMILIES = "permissions_mixed_families"


class PermissionRequestError(ValueError):
    """A permission list that can never be granted temporarily. `code` (a constant above) says why."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def with_companions(permissions: Iterable[Permission]) -> frozenset[Permission]:
    """The permissions plus every companion they need (repeated until nothing more is needed)."""
    granted = set(permissions)
    while needed := set().union(*(COMPANION_PERMISSIONS.get(p, frozenset()) for p in granted)) - granted:
        granted |= needed
    return frozenset(granted)


def fits_one_family(permissions: frozenset[Permission]) -> bool:
    return any(permissions <= family for family in PERMISSION_FAMILIES.values())


def final_permission_grant(requested: Iterable[str]) -> frozenset[Permission]:
    """Plan section 4.2, steps 1-5: check a REQUESTED permission list and return the exact final grant - the
    request plus its companions. Raises PermissionRequestError. The input is never repaired: a duplicate or an
    unknown name is refused, not dropped (owner decision 2026-12-08)."""
    if isinstance(requested, str | bytes) or not isinstance(requested, Iterable):
        raise PermissionRequestError(NOT_A_LIST)
    names = list(requested)
    if not names:
        raise PermissionRequestError(EMPTY)
    if not all(isinstance(name, str) for name in names):
        raise PermissionRequestError(UNKNOWN)
    if len(set(names)) != len(names):
        raise PermissionRequestError(DUPLICATE)
    asked: set[Permission] = set()
    for name in names:
        try:
            permission = Permission(name)
        except ValueError:
            raise PermissionRequestError(UNKNOWN) from None
        if permission not in ELEVATABLE_PERMISSIONS:
            raise PermissionRequestError(NOT_ELEVATABLE)
        asked.add(permission)
    if not fits_one_family(frozenset(asked)):
        raise PermissionRequestError(MIXED_FAMILIES)
    final = with_companions(asked)
    if not (final <= ELEVATABLE_PERMISSIONS and fits_one_family(final)):  # cannot happen with today's map
        raise PermissionRequestError(MIXED_FAMILIES)
    return final


def grant_permissions(role: str | None, stored_permissions: Iterable[str] | None) -> frozenset[Permission]:
    """What ONE running grant gives (plan section 4.3). Fail closed, and never expanded:

    * a role grant (Phase 6): exactly that role's permissions - if the role can be temporary at all;
    * a permission grant (Phase 7): exactly the stored list - only if it passes every check of a request AND
      already holds every companion it needs. Nothing is added here: the list was completed before it was
      stored and approved, and adding now would grant what nobody approved.

    Anything else - both or neither set, an unknown role or name, a mix of families, a duplicate, a missing
    companion - gives NOTHING, never a partial grant."""
    if (role is None) == (stored_permissions is None):
        return _nothing("a grant must be a role or a permission list - not both, not neither")
    if role is not None:
        try:
            temporary = Role(role)
        except ValueError:
            return _nothing("unknown role")
        if temporary not in ELEVATABLE_ROLES:
            return _nothing("a role that can never be temporary")
        return ROLE_PERMISSIONS[temporary]
    if isinstance(stored_permissions, str | bytes):
        return _nothing(NOT_A_LIST)
    stored = list(stored_permissions)
    try:
        final = final_permission_grant(stored)
    except PermissionRequestError as refused:
        return _nothing(refused.code)
    if final != frozenset(stored):
        return _nothing("a required companion permission is missing")
    return final


def _nothing(reason: str) -> frozenset[Permission]:
    logger.warning("Ignoring a temporary grant that cannot count: %s", reason)
    return frozenset()
