"""The ONLY place that decides which role may do what (ADR-0011, docs/phase-2-design.md section 5).

Who HOLDS a role lives in the database (employee_roles) and is read on every request.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from enum import StrEnum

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


class Role(StrEnum):
    """Roles stored in employee_roles. "employee" is implicit for every active employee."""

    COMPANY_ADMIN = "company_admin"
    HR_MANAGER = "hr_manager"
    IT_ADMIN = "it_admin"


P = Permission

# Every active employee, whatever their roles.
EMPLOYEE_BASELINE = frozenset(
    {P.SELF_READ, P.SELF_MANAGE_PASSKEYS, P.COMPANY_READ, P.DEPARTMENT_READ, P.EMPLOYEE_READ_DIRECTORY}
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
}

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
