"""Health endpoints used by Docker, load balancers and monitoring.

* ``/health`` (liveness): "is the process alive?" - never touches dependencies.
* ``/ready``  (readiness): "can it serve requests?" - checks the database.

Both are unauthenticated, so they reveal nothing useful to an attacker: no versions, hostnames
or error details. Failure details go to the server log only.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Request, Response, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger(__name__)

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
async def ready(request: Request, response: Response) -> dict[str, object]:
    engine = request.app.state.engine
    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
    except SQLAlchemyError:
        logger.warning("Readiness check failed: database unavailable", exc_info=True)
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "unavailable", "checks": {"database": "unavailable"}}
    return {"status": "ready", "checks": {"database": "ok"}}
