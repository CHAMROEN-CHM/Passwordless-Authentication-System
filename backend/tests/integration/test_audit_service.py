"""Audit service against the real (test) database, as the runtime role."""

from __future__ import annotations

import json
import logging
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.audit.service import Actor, ActorType, AuditEntry, Outcome, RequestMeta, record, record_separately
from app.db.models import Department
from app.db.session import build_engine, build_session_factory
from app.db.tenant import set_tenant_context, set_user_context
from tests.support.tokens import TokenFactory, new_signing_key

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

JWT = TokenFactory(new_signing_key()).issue()


@pytest.fixture
async def session_factory(test_database):
    engine = build_engine(test_database.app_settings)
    yield build_session_factory(engine)
    await engine.dispose()


def _entry(company_id, *, action="employee.created", outcome=Outcome.SUCCESS, details=None) -> AuditEntry:
    return AuditEntry(
        action=action,
        outcome=outcome,
        actor=Actor(ActorType.EMPLOYEE, id=uuid.uuid4(), sub=uuid.uuid4()),
        company_id=company_id,
        target_type="employee",
        target_id=uuid.uuid4(),
        reason="test",
        details=details or {},
    )


def _rows(superuser_engine, request_id):
    with superuser_engine.connect() as su:
        return (
            su.execute(
                text(
                    "SELECT *, now() - occurred_at AS age FROM accesshub.audit_events WHERE request_id = :r"
                ),
                {"r": request_id},
            )
            .mappings()
            .all()
        )


async def test_event_is_stored_with_actor_tenant_action_target_time_and_result(
    session_factory, superuser_engine, tenants
) -> None:
    meta = RequestMeta(request_id=uuid.uuid4(), ip_address="127.0.0.1", user_agent="pytest")
    entry = _entry(tenants.acme.id)
    async with session_factory() as session, session.begin():
        await set_tenant_context(session, tenants.acme.id)
        await record(session, entry, meta)

    (row,) = _rows(superuser_engine, meta.request_id)
    assert row["company_id"] == tenants.acme.id
    assert (row["actor_type"], row["actor_id"], row["actor_sub"]) == (
        "employee",
        entry.actor.id,
        entry.actor.sub,
    )
    assert (row["action"], row["outcome"], row["reason"]) == ("employee.created", "success", "test")
    assert (row["target_type"], row["target_id"]) == ("employee", entry.target_id)
    assert row["age"].total_seconds() < 60  # timestamp comes from the database clock
    assert str(row["ip_address"]) == "127.0.0.1" and row["user_agent"] == "pytest"


async def test_secrets_never_reach_the_audit_table(session_factory, superuser_engine, tenants) -> None:
    meta = RequestMeta(request_id=uuid.uuid4())
    details = {"access_token": JWT, "note": f"copied {JWT}", "client_secret": "s3cr3t", "role": "it_admin"}
    async with session_factory() as session, session.begin():
        await set_tenant_context(session, tenants.acme.id)
        await record(session, _entry(tenants.acme.id, details=details), meta)

    (row,) = _rows(superuser_engine, meta.request_id)
    stored = json.dumps(row["details"])
    assert JWT not in stored and "s3cr3t" not in stored
    assert row["details"]["role"] == "it_admin"


async def test_event_cannot_be_written_into_another_companys_trail(session_factory, tenants) -> None:
    async with session_factory() as session:
        await set_tenant_context(session, tenants.acme.id)
        with pytest.raises(DBAPIError, match="row-level security"):
            await record(session, _entry(tenants.beta.id), RequestMeta(request_id=uuid.uuid4()))


async def test_platform_level_events_need_an_empty_tenant_context(session_factory, tenants) -> None:
    async with session_factory() as session, session.begin():
        await record(
            session, _entry(None, action="auth.principal_not_found"), RequestMeta(request_id=uuid.uuid4())
        )

    async with session_factory() as session:
        await set_tenant_context(session, tenants.acme.id)
        with pytest.raises(DBAPIError, match="row-level security"):
            await record(session, _entry(None), RequestMeta(request_id=uuid.uuid4()))


async def test_denied_action_is_recorded_even_though_its_transaction_rolls_back(
    session_factory, superuser_engine, tenants
) -> None:
    meta = RequestMeta(request_id=uuid.uuid4())
    async with session_factory() as session:
        await set_user_context(session, tenants.acme.employees["employee"].keycloak_user_id)
        await set_tenant_context(session, tenants.acme.id)
        session.add(Department(company_id=tenants.acme.id, name=f"Doomed {uuid.uuid4().hex[:6]}"))
        await session.flush()
        await session.rollback()  # the request is denied: its work is undone...

    denied = _entry(tenants.acme.id, action="authz.denied", outcome=Outcome.DENIED)
    await record_separately(session_factory, denied, meta)  # ...but the denial is still recorded

    (row,) = _rows(superuser_engine, meta.request_id)
    assert (row["action"], row["outcome"]) == ("authz.denied", "denied")


async def test_separate_audit_write_failure_is_logged_not_raised(session_factory, caplog) -> None:
    unknown_company = uuid.uuid4()  # violates the companies foreign key
    with caplog.at_level(logging.ERROR):
        await record_separately(
            session_factory, _entry(unknown_company), RequestMeta(request_id=uuid.uuid4())
        )

    assert "Could not write audit event employee.created" in caplog.text
