"""Request and response models.

Inputs reject unknown fields (extra="forbid"): sending `company_id`, `status`, `keycloak_user_id` or
`email` where it is not allowed is a 422, never silently accepted (mass-assignment protection).
Outputs never contain internal identifiers such as the Keycloak user id.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator, model_validator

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


class MeOut(BaseModel):
    type: Literal["employee", "platform_admin"]
    employee: EmployeeOut | None = None
    company: CompanyOut | None = None
    roles: list[str]
    permissions: list[str]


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
