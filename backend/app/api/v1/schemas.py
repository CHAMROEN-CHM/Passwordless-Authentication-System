"""Request and response models.

Inputs reject unknown fields (extra="forbid"): sending `company_id`, `status`, `keycloak_user_id` or
`email` where it is not allowed is a 422, never silently accepted (mass-assignment protection).
Outputs never contain internal identifiers such as the Keycloak user id.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from app.authz.permissions import PermissionRequestError, final_permission_grant

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
CompanyName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
JobTitle = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=150)]
Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")]
Email = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Output(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------- companies


class CompanyCreate(Input):
    name: CompanyName
    slug: Slug


class CompanyStatusUpdate(Input):
    status: Literal["active", "suspended"]


class CompanyUpdate(Input):
    name: CompanyName


class CompanyOut(Output):
    id: uuid.UUID
    name: str
    slug: str
    status: str


# ---------------------------------------------------------------- departments


class DepartmentIn(Input):
    name: Name


class DepartmentOut(Output):
    id: uuid.UUID
    name: str


# ---------------------------------------------------------------- employees


class EmployeeCreate(Input):
    email: Email
    first_name: Name
    last_name: Name
    job_title: JobTitle | None = None
    department_id: uuid.UUID | None = None

    @field_validator("email")
    @classmethod
    def _lowercase(cls, email: str) -> str:
        return email.lower()


class AdminBootstrap(Input):
    email: Email
    first_name: Name
    last_name: Name

    @field_validator("email")
    @classmethod
    def _lowercase(cls, email: str) -> str:
        return email.lower()


class EmployeeUpdate(Input):
    """Partial update. E-mail is deliberately NOT changeable in Phase 2 (it is the sign-in identity)."""

    first_name: Name | None = None
    last_name: Name | None = None
    job_title: JobTitle | None = None
    department_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _something_to_change(self) -> EmployeeUpdate:
        if not self.model_fields_set:
            raise ValueError("Provide at least one field to change")
        if ("first_name" in self.model_fields_set and self.first_name is None) or (
            "last_name" in self.model_fields_set and self.last_name is None
        ):
            raise ValueError("first_name and last_name cannot be empty")
        return self

    def changes(self) -> dict:
        return {name: getattr(self, name) for name in self.model_fields_set}


class EmployeeDirectoryOut(Output):
    """What every employee may see about colleagues."""

    id: uuid.UUID
    first_name: str
    last_name: str
    email: str
    job_title: str | None
    department_id: uuid.UUID | None


class EmployeeOut(EmployeeDirectoryOut):
    """Full record (HR, IT, company admins)."""

    status: str
    created_at: datetime
    activated_at: datetime | None
    offboarded_at: datetime | None


class RolesOut(BaseModel):
    employee_id: uuid.UUID
    roles: list[str]


class ElevationOut(BaseModel):
    """A temporary grant that counts right now. `seconds_left` is measured by the DATABASE clock at the start
    of this request; the portal only displays it - the server decides on every request. Phase 6: a whole
    role (`role` set). Phase 7 (ADR-0017): a permission grant (`role` null). `permissions` is always exactly
    what this grant gives right now (sorted); a grant that would give nothing is never listed."""

    access_request_id: uuid.UUID
    role: str | None
    permissions: list[str]
    expires_at: datetime
    seconds_left: int


class MeOut(BaseModel):
    type: Literal["employee", "platform_admin"]
    employee: EmployeeOut | None = None
    company: CompanyOut | None = None
    roles: list[str]  # standing roles
    permissions: list[str]  # everything the caller may do now: standing roles + running temporary roles
    elevations: list[ElevationOut] = Field(default_factory=list)


# ---------------------------------------------------------------- invitations


class InvitationCreate(Input):
    """No fields on purpose: the link always goes to the e-mail address on record (decision D12).
    Sending e.g. `email` or `company_id` is a 422, never silently accepted."""


class InvitationOut(Output):
    """Safe metadata only. Never the token, never its hash. `status` is the effective status: an
    invitation whose time has run out is reported as `expired`."""

    id: uuid.UUID
    employee_id: uuid.UUID
    purpose: str
    status: str
    sent_to_email: str
    created_at: datetime
    expires_at: datetime
    redeemed_at: datetime | None
    completed_at: datetime | None
    closed_at: datetime | None


class InvitationRedeem(Input):
    """Body of the PUBLIC redeem endpoint. The token comes from the link's URL fragment (never a query
    string). Nothing else is accepted: no e-mail, no company, no employee."""

    token: Annotated[str, StringConstraints(max_length=128)]


class RedeemOut(Output):
    """`check_email`: Keycloak has e-mailed a 10-minute passkey set-up link. `sign_in`: a passkey already
    exists, so the portal should simply start the passkey login (activation follows in step 3.5)."""

    next_step: Literal["check_email", "sign_in"]


class ActivationOut(Output):
    """POST /activation succeeded, or there was nothing left to do (already active)."""

    status: Literal["active"]


# ---------------------------------------------------------------- passkeys (step 3.7)


class PasskeyOut(Output):
    """PUBLIC metadata of one passkey, read live from Keycloak. Never key material: the private key never
    leaves    the person's device, and Keycloak keeps the public key."""

    id: str
    label: str | None
    created_at: datetime | None


class PasskeySyncOut(Output):
    """POST /me/passkeys/sync: the caller's passkeys now, and how many were newly recorded / found removed."""

    passkeys: list[PasskeyOut]
    added: int
    removed: int


class PasskeyResetIn(Input):
    """The IT reset's verification record (D9): software cannot verify a human, but it can force the
    record."""

    reason: Literal["lost_device", "compromised", "new_device"]
    verification_method: Literal["in_person", "video_call_with_id", "manager_confirmation"]
    ticket_reference: Annotated[
        str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._#/-]{0,63}$")
    ]


class PasskeyResetOut(Output):
    """The person is `invited` again; a new passkey_reset invitation went to the address on record."""

    status: Literal["invited"]
    passkeys_removed: int
    invitation_expires_at: datetime


# ---------------------------------------------------------------- privileged access (Phase 6, ADR-0009)

# One line of plain text: no control characters (it is shown to administrators and kept in the audit log).
AccessReason = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=10, max_length=500, pattern=r"^[^\x00-\x1f\x7f]+$"),
]


# Phase 7 (ADR-0017 Decision B): the ONLY permissions a permission request may name - exactly
# app.authz.permissions.ELEVATABLE_PERMISSIONS (tests/unit/test_fine_grained_api.py keeps the two in step).
ElevatablePermission = Literal[
    "credential:read",
    "credential:reset",
    "department:manage",
    "employee:create",
    "employee:invite",
    "employee:offboard",
    "employee:reactivate",
    "employee:read",
    "employee:suspend",
    "employee:update",
    "role:read",
]


class AccessRequestCreate(Input):
    """Ask for TEMPORARY access for yourself: EITHER a whole role (Phase 6) OR specific permissions (Phase 7,
    ADR-0017) - exactly one of the two. Only these two roles, these eleven permissions and these five
    durations exist (decisions Q2, Q4, ADR-0017 Decision B): `company_admin`, any other role, any other
    permission or any other duration is a 422. A permission list must not be empty, repeat a name or mix the
    HR-only and IT-only permissions (422); the server adds the companions it needs and stores the final list.
    Nothing else is accepted - not an employee, a company or an approver."""

    role: Literal["hr_manager", "it_admin"] | None = None
    permissions: list[ElevatablePermission] | None = Field(default=None, min_length=1, max_length=11)
    duration_minutes: Literal[15, 30, 60, 120, 240]
    reason: AccessReason

    @model_validator(mode="after")
    def _a_role_or_permissions(self) -> AccessRequestCreate:
        if (self.role is None) == (self.permissions is None):
            raise ValueError("give either role or permissions")
        if self.permissions is not None:
            try:
                final_permission_grant(self.permissions)
            except PermissionRequestError as refused:
                raise ValueError(refused.code) from None
        return self


class AccessRequestOut(Output):
    """`status` is the EFFECTIVE status: pending, approved (running), rejected, cancelled, revoked, or
    expired - which a pending request older than 24 hours, or a grant past `expires_at`, already reads as.

    A role request has `role` (and `permissions` null); a permission request has `permissions` - the STORED
    final list, the request plus its companions - (and `role` null). `granted_permissions` is always what
    the request gives once approved: the role's permissions, or exactly the stored list (sorted). It is what
    the approver approves - the portal shows it and never works it out itself."""

    id: uuid.UUID
    employee_id: uuid.UUID
    requester_name: str
    requester_email: str
    role: str | None
    permissions: list[str] | None
    granted_permissions: list[str]
    duration_minutes: int
    reason: str
    status: str
    requested_at: datetime
    pending_until: datetime
    decided_by_name: str | None
    decided_at: datetime | None
    expires_at: datetime | None
    seconds_left: int | None
    closed_by_name: str | None
    closed_at: datetime | None
    close_reason: str | None


class PrivilegedActivityOut(Output):
    """One audit event about privileged access (E6): a request's lifecycle, or an action done under a
    temporary role. `access_request_id` and `role`: with `under_temporary_role`, the exact grant that
    authorised the action; otherwise the request the event is about. `target_type` / `target_id` always say
    what it is about - so a lifecycle event done under ANOTHER grant (a temporary HR manager suspends
    someone, which ends that person's grant) names both requests."""

    id: uuid.UUID
    occurred_at: datetime
    action: str
    outcome: str
    reason: str | None
    actor_type: str
    actor_id: uuid.UUID | None
    actor_name: str | None
    target_type: str | None
    target_id: uuid.UUID | None
    access_request_id: uuid.UUID | None
    role: str | None
    # Phase 7: the exact permission a grant gave for this action; null for lifecycle events and for events
    # recorded before Phase 7.
    permission: str | None
    under_temporary_role: bool
