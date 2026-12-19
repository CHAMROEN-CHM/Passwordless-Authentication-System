"""Finance demo application (Phase 4.3). Run (only on the loopback interface, never 0.0.0.0):

    cd backend
    .venv/Scripts/python -m uvicorn demo_apps.finance.main:create_app --factory --host 127.0.0.1 --port 8002

It needs `FINANCE_APP_CLIENT_SECRET` (environment or the git-ignored `.env`; adding it needs separate
approval, see docs/phase-4-plan.md section 18) and the `finance-app` client in the realm named by
`FINANCE_APP_ISSUER`. It reuses the shared `demo_apps.oidc` module unchanged - there is no Finance-specific
authentication code.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable

import httpx
from fastapi import FastAPI

from demo_apps.oidc.app import create_relying_party_app
from demo_apps.oidc.config import FinanceSettings
from demo_apps.records_content import RecordsContent
from demo_apps.tenant_data import Record, pick, record_id

VENDORS = (
    "Northwind Supplies",
    "Blue Harbor Logistics",
    "Cedar Office Co.",
    "Atlas Cloud Hosting",
    "Pioneer Travel",
    "Granite Facilities",
)
STATUSES = ("Draft", "Awaiting approval", "Approved", "Paid")
AMOUNTS = ("120.00", "480.50", "1,250.00", "2,999.99", "75.25", "640.00", "3,400.00", "915.10")
INVOICE_COUNT = 6


def invoices(organization_id: uuid.UUID) -> list[Record]:
    """Fictional invoices of ONE organization (deterministic per organization id)."""
    records = []
    for number in range(INVOICE_COUNT):
        records.append(
            Record(
                id=record_id(organization_id, "invoice", number),
                organization_id=organization_id,
                kind="invoice",
                fields=(
                    ("number", f"INV-{1001 + number}"),
                    ("vendor", pick(organization_id, "invoice", number, "vendor", VENDORS)),
                    ("amount", pick(organization_id, "invoice", number, "amount", AMOUNTS) + " USD"),
                    ("status", pick(organization_id, "invoice", number, "status", STATUSES)),
                ),
            )
        )
    return records


CONTENT = RecordsContent(
    section_title="Invoices",
    path="/invoices",
    singular="invoice",
    columns=(("number", "Invoice"), ("vendor", "Vendor"), ("amount", "Amount"), ("status", "Status")),
    build_records=invoices,
    note="Fictional demo data, scoped to your organization only.",
)


def create_app(
    settings: FinanceSettings | None = None,
    *,
    http_client: httpx.AsyncClient | None = None,
    clock: Callable[[], float] = time.time,
) -> FastAPI:
    return create_relying_party_app(
        settings or FinanceSettings(), CONTENT, http_client=http_client, clock=clock
    )
