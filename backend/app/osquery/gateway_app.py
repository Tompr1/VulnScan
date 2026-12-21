"""
The agent gateway: the only process osquery agents talk to.

    uvicorn app.osquery.gateway_app:app --port 8890

It runs apart from the platform's API, with nothing of the platform but
its own database role (DATABASE_URL names it): no SECRET_KEY, no Redis, no
data volume. A device that takes it over reaches the osquery tables of the
client whose address it called, nothing more.

Every route sits under /agent/<public_id>/v1/: the public id names the
client, and the client is never read from the body.

    enroll   the client's secret → the device's node key
    config   the queries the device runs (none while it waits for approval)
    log      the snapshots ("result") and errors ("status") it sends back
    distributed/read, distributed/write
             the live queries it must run now, and its answers
    update, update/package
             asked by the device's update program, not by osquery: the version
             to install, and its official package (app.osquery.updater)
    update/removed
             told by the uninstall script, or by the update program that finds
             osquery gone: the device is no longer followed

A node key unknown at this address, or of a blocked device, is answered
with node_invalid: osquery then enrolls again, and a blocked device is
refused there.
"""
from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from sqlalchemy import text

from app.core.config import settings
from app.core.net import client_ip, is_https
from app.core.production import PRODUCTION
from app.db.session import SessionLocal
from app.osquery import collection
from app.osquery.enrollment import NodeStatus, Refusal
from app.osquery.gateway import NodeIdentity, OsqueryGateway
from app.osquery.limits import BodyLimit, SlidingWindow
from app.osquery.live.delivery import ACCELERATE_SECONDS, LiveDelivery, read_answers
from app.osquery.protocol import HostFacts, invalid
from app.osquery.updater import NOTHING, Offer, UpdateDelivery, Visit

logger = logging.getLogger("v0cday.osquery.gateway")

# Enrollments are small; result logs are sent in batches.
MAX_BODY_BYTES = 8 * 1024 * 1024
_PUBLIC_ID = re.compile(r"^[A-Za-z0-9]{8,64}$")

# A refusal answered with node_invalid, as osquery expects, and the status
# that tells an operator reading logs why.
_REFUSALS = {
    Refusal.UNKNOWN_CLIENT: 404,
    Refusal.WRONG_SECRET: 401,
    Refusal.NO_IDENTIFIER: 400,
    Refusal.BLOCKED: 403,
    Refusal.IN_TRASH: 403,
    Refusal.TOO_MANY_DEVICES: 403,
    Refusal.RETRY: 503,
}


class UnsafeGatewayConfiguration(RuntimeError):
    pass


def check_gateway_settings() -> None:
    if (settings.APP_ENV or "").lower() == PRODUCTION and not settings.OSQUERY_REQUIRE_HTTPS:
        raise UnsafeGatewayConfiguration("Refusing to start in production: OSQUERY_REQUIRE_HTTPS is off")


def build_gateway() -> OsqueryGateway:
    return OsqueryGateway(SessionLocal, lambda: datetime.now(timezone.utc), settings.OSQUERY_MAX_DEVICES_PER_CLIENT)


def create_app(gateway: OsqueryGateway | None = None, enroll_limit: SlidingWindow | None = None,
               node_limit: SlidingWindow | None = None, failure_limit: SlidingWindow | None = None,
               live: LiveDelivery | None = None, updates: UpdateDelivery | None = None,
               download_limit: SlidingWindow | None = None) -> FastAPI:
    check_gateway_settings()
    gateway = gateway or build_gateway()
    live = live or LiveDelivery(SessionLocal, lambda: datetime.now(timezone.utc))
    enroll_limit = enroll_limit or SlidingWindow(settings.OSQUERY_ENROLLMENTS_PER_MINUTE, 60, time.monotonic)
    # Requests of one device, and requests with a wrong node key from one address.
    node_limit = node_limit or SlidingWindow(settings.OSQUERY_REQUESTS_PER_MINUTE, 60, time.monotonic)
    failure_limit = failure_limit or SlidingWindow(settings.OSQUERY_REQUESTS_PER_MINUTE, 60, time.monotonic)
    updates = updates or UpdateDelivery(SessionLocal, settings.OSQUERY_UPDATE_DIR)
    # A package weighs 15 to 35 MB and a device tries once a day.
    download_limit = download_limit or SlidingWindow(5, 3600, time.monotonic)
    app = FastAPI(title="v0cday agent gateway", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodyLimit, max_bytes=MAX_BODY_BYTES)

    @app.exception_handler(HTTPException)
    async def _http_error(_request: Request, exc: HTTPException):
        return JSONResponse(invalid(str(exc.detail)) if exc.status_code in (401, 404) else {"error": str(exc.detail)},
                            status_code=exc.status_code)

    @app.exception_handler(Exception)
    async def _unexpected(_request: Request, exc: Exception):
        logger.exception("Agent gateway error: %s", type(exc).__name__)
        return JSONResponse({"error": "internal error"}, status_code=500)

    @app.get("/healthz")
    def healthz():
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        return {"ok": True}

    @app.post("/agent/{public_id}/v1/enroll")
    async def enroll(public_id: str, request: Request):
        """osquery's enrollment: the client's secret and the device's host
        identifier, traded for the device's node key."""
        _require_secure(request)
        _require_public_id(public_id)
        ip = client_ip(request)
        if not enroll_limit.allow(ip):
            return JSONResponse({"error": "too many enrollments from this address, try again later"}, status_code=429)
        body = await _json_body(request)
        # Database work off the event loop.
        enrolled = await run_in_threadpool(gateway.enroll, public_id, _str(body.get("enroll_secret")),
                                           body.get("host_identifier"), HostFacts.of(body.get("host_details")), ip)
        if enrolled.node_key is None:
            logger.info("Enrollment refused (%s) at %s from %s", enrolled.refusal, public_id[:6], ip)
            return JSONResponse(invalid(enrolled.refusal.value), status_code=_REFUSALS[enrolled.refusal])
        return {"node_key": enrolled.node_key, "node_invalid": False}

    async def _identify(public_id: str, request: Request) -> tuple[NodeIdentity | None, dict, JSONResponse | None]:
        """The device signing this request, its body, or the answer to give instead."""
        _require_secure(request)
        _require_public_id(public_id)
        ip = client_ip(request)
        if failure_limit.exceeded(ip):
            return None, {}, JSONResponse({"error": "too many failed requests from this address"}, status_code=429)
        body = await _json_body(request)
        identity = await run_in_threadpool(gateway.authenticate, public_id, _str(body.get("node_key")), ip)
        if identity is None:
            failure_limit.allow(ip)
            return None, body, JSONResponse(invalid("unknown_node"), status_code=401)
        if not node_limit.allow(str(identity.id)):
            return None, body, JSONResponse({"error": "too many requests from this device"}, status_code=429)
        return identity, body, None

    @app.post("/agent/{public_id}/v1/config")
    async def config(public_id: str, request: Request):
        identity, _body, refused = await _identify(public_id, request)
        if refused:
            return refused
        awaited = await run_in_threadpool(gateway.awaited_queries, identity)
        return collection.agent_config(identity.status == NodeStatus.ACTIVE, settings.OSQUERY_SNAPSHOT_INTERVAL, awaited)

    @app.post("/agent/{public_id}/v1/log")
    async def log(public_id: str, request: Request):
        identity, body, refused = await _identify(public_id, request)
        if refused:
            return refused
        kind, data = body.get("log_type"), body.get("data")
        if kind == "result" and identity.status == NodeStatus.ACTIVE:
            # Reading a large batch is work too: off the event loop.
            await run_in_threadpool(
                lambda: gateway.store_results(identity, collection.latest_snapshots(data, gateway.now())))
        elif kind == "status":
            message = collection.last_error(data)
            if message:
                await run_in_threadpool(gateway.record_error, identity, message)
        return {"node_invalid": False}

    @app.post("/agent/{public_id}/v1/distributed/read")
    async def distributed_read(public_id: str, request: Request):
        identity, _body, refused = await _identify(public_id, request)
        if refused:
            return refused
        questions = await run_in_threadpool(live.questions_for, identity)
        return {"queries": questions, "node_invalid": False, **({"accelerate": ACCELERATE_SECONDS} if questions else {})}

    @app.post("/agent/{public_id}/v1/distributed/write")
    async def distributed_write(public_id: str, request: Request):
        identity, body, refused = await _identify(public_id, request)
        if refused:
            return refused
        await run_in_threadpool(lambda: live.keep(identity, read_answers(body)))
        return {"node_invalid": False}

    async def _offer(public_id: str, request: Request, ask: Callable[[str | None, dict], Visit]
                     ) -> tuple[Offer | None, dict, JSONResponse | None]:
        """What ``ask`` gives the device whose program signs this request."""
        _require_secure(request)
        _require_public_id(public_id)
        ip = client_ip(request)
        if failure_limit.exceeded(ip):
            return None, {}, JSONResponse({"error": "too many failed requests from this address"}, status_code=429)
        body = await _json_body(request)
        key = _str(body.get("key"))
        if key and not node_limit.allow(f"update:{key}"):
            return None, body, JSONResponse({"error": "too many requests from this device"}, status_code=429)
        visit = await run_in_threadpool(ask, key, body)
        if not visit.known:
            # Not an error for a new device: osquery has not reported its key yet.
            failure_limit.allow(ip)
        return visit.offer, body, None

    @app.post("/agent/{public_id}/v1/update")
    async def update(public_id: str, request: Request):
        offer, _body, refused = await _offer(public_id, request, lambda key, body: updates.visit(
            public_id, key, _str(body.get("platform")), _str(body.get("installed"))))
        return refused or PlainTextResponse(offer.text() if offer else NOTHING)

    @app.post("/agent/{public_id}/v1/update/package")
    async def update_package(public_id: str, request: Request):
        offer, body, refused = await _offer(public_id, request, lambda key, body: updates.package(
            public_id, key, _str(body.get("platform")), _str(body.get("installed")), _str(body.get("version"))))
        if refused:
            return refused
        if offer is None:
            raise HTTPException(409, "no update for this device")
        if not download_limit.allow(str(body.get("key"))):
            return JSONResponse({"error": "too many downloads from this device"}, status_code=429)
        return FileResponse(offer.path, media_type="application/octet-stream")

    @app.post("/agent/{public_id}/v1/update/removed")
    async def removed(public_id: str, request: Request):
        _require_secure(request)
        _require_public_id(public_id)
        ip = client_ip(request)
        if failure_limit.exceeded(ip):
            return JSONResponse({"error": "too many failed requests from this address"}, status_code=429)
        body = await _json_body(request)
        known = await run_in_threadpool(updates.removed, public_id, _str(body.get("key")), _str(body.get("by")))
        if not known:
            failure_limit.allow(ip)
        return PlainTextResponse(f"known={'yes' if known else 'no'}\n")

    return app


def _require_secure(request: Request) -> None:
    if settings.OSQUERY_REQUIRE_HTTPS and not is_https(request):
        raise HTTPException(403, "The agent API is only served over HTTPS")


def _require_public_id(public_id: str) -> None:
    if not _PUBLIC_ID.match(public_id):
        raise HTTPException(404, "unknown_client")


async def _json_body(request: Request) -> dict:
    try:
        body = json.loads(await request.body() or b"{}")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "the body is not JSON") from None
    if not isinstance(body, dict):
        raise HTTPException(400, "the body is not a JSON object")
    return body


def _str(value: object) -> str | None:
    return value if isinstance(value, str) and len(value) <= 512 else None


app = create_app()
