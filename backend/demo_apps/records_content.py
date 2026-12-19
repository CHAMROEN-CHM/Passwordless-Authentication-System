"""Shared page logic for an application whose content is a list of organization-scoped records (HR employees,
Finance invoices). The applications differ only in their data and labels; access control comes entirely from
the shared relying party (`rp.current_user`) and the organization in the verified tokens.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from html import escape

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse

from demo_apps.oidc.app import CurrentUser, PageError, RelyingParty
from demo_apps.tenant_data import Record, find


@dataclass(frozen=True)
class RecordsContent:
    section_title: str  # "Employee directory"
    path: str  # "/employees"
    singular: str  # "employee"
    columns: tuple[tuple[str, str], ...]  # (field name, column label); the first is the link text
    build_records: Callable[[uuid.UUID], Sequence[Record]]
    note: str

    def records(self, user: CurrentUser) -> Sequence[Record]:
        return self.build_records(user.signed_in.organization.id)

    def home(self, rp: RelyingParty, user: CurrentUser) -> str:
        org = escape(user.signed_in.organization.alias)
        count = len(self.records(user))
        return (
            f'<div class="card"><h1>{escape(rp.settings.display_name)}</h1>'
            f"<p>Signed in through AccessHub single sign-on for organization <strong>{org}</strong>.</p>"
            f'<p><a class="button" href="{self.path}">{escape(self.section_title)} ({count})</a></p>'
            f'<p class="muted">{escape(self.note)}</p></div>'
        )

    def routes(self, rp: RelyingParty) -> APIRouter:
        router = APIRouter()
        content = self

        @router.get(self.path, response_class=HTMLResponse)
        async def list_records(user: CurrentUser = Depends(rp.current_user)) -> HTMLResponse:
            rows = "".join(content._row(record) for record in content.records(user))
            head = "".join(f"<th>{escape(label)}</th>" for _, label in content.columns)
            body = (
                f'<div class="card"><h1>{escape(content.section_title)}</h1>'
                f'<p class="muted">{escape(content.note)}</p>'
                f"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div>"
            )
            rp.audit.record("records", "listed", kind=content.singular, **rp.audit_user(user))
            return rp.page(content.section_title, body, user)

        @router.get(self.path + "/{record_id}", response_class=HTMLResponse)
        async def show_record(record_id: str, user: CurrentUser = Depends(rp.current_user)) -> HTMLResponse:
            record = find(content.records(user), user.signed_in.organization.id, record_id)
            if record is None:
                # Unknown, malformed or ANOTHER organization's id: one answer for all (no existence oracle).
                rp.audit.record("record", "not_found", kind=content.singular, **rp.audit_user(user))
                raise PageError(
                    404,
                    "Not found",
                    f"This {content.singular} does not exist.",
                    action_href=content.path,
                    action_label="Back",
                )
            rows = "".join(
                f"<tr><th>{escape(label)}</th><td>{escape(record.get(name))}</td></tr>"
                for name, label in content.columns
            )
            body = (
                f'<div class="card"><h1>{escape(record.get(content.columns[0][0]))}</h1>'
                f"<table>{rows}</table>"
                f'<p><a href="{content.path}">Back to the list</a></p></div>'
            )
            rp.audit.record(
                "record", "viewed", kind=content.singular, record=str(record.id), **rp.audit_user(user)
            )
            return rp.page(content.section_title, body, user)

        return router

    def _row(self, record: Record) -> str:
        cells = []
        for index, (name, _) in enumerate(self.columns):
            value = escape(record.get(name))
            if index == 0:
                value = f'<a href="{self.path}/{record.id}">{value}</a>'
            cells.append(f"<td>{value}</td>")
        return "<tr>" + "".join(cells) + "</tr>"
