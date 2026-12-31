"""Two explicitly bound listeners; no upstream requests or routing changes."""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass, field

from aiohttp import web

from .protocol import CONTENT_TYPE, FULL_ROW_WIDTH, HEADLINE_WIDTH
from .state import ControlError, DisplayState, MAX_TTL, MIN_TTL, valid_uuid

API_VERSION = 1
CONTROL_LIMIT = 4096
# Provisional lab cap, not a measured hardware maximum.
DEVICE_LIMIT = 16384
REQUEST_TIMEOUT = 5
CONCURRENCY = 8
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43,128}")
SETTINGS = web.AppKey("settings", object)
STATE = web.AppKey("state", DisplayState)
ACTIVE = web.AppKey("active", list)
TLS_STATUS = web.AppKey("tls_status", object)
TLS_ROTATION_BUNDLE = web.AppKey("tls_rotation_bundle", object)
ROTATION_EXCHANGE = web.AppKey("rotation_exchange", object)


@dataclass(frozen=True)
class Enrollment:
    display_id: str
    label: str
    source: str
    token: str = field(repr=False)

    def __post_init__(self):
        if not valid_uuid(self.display_id):
            raise ValueError("display_id must be a locally generated UUID4")
        if type(self.label) is not str or not 1 <= len(self.label) <= 64:
            raise ValueError("invalid display label")
        if type(self.source) is not str:
            raise ValueError("invalid device source")
        source = ipaddress.IPv4Address(self.source)
        if not any(source in ipaddress.IPv4Network(net) for net in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError("invalid device source")
        if type(self.token) is not str or not TOKEN_PATTERN.fullmatch(self.token):
            raise ValueError("token must be a strong URL-safe credential")

    def descriptor(self) -> dict:
        return {
            "id": self.display_id,
            "label": self.label,
            "model": "FlightWall Mini",
            "tested_firmware": "4.2.6",
            "capabilities": {
                "profile": "no_logo_three_line",
                "full_row_width": FULL_ROW_WIDTH,
                "headline_width": HEADLINE_WIDTH,
                "max_ttl_seconds": MAX_TTL,
                "min_ttl_seconds": MIN_TTL,
                "glyphs": "uppercase_ascii_digits_space",
                "local_only": True,
            },
        }


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("nonfinite")


async def _read(request: web.Request, limit: int) -> bytes:
    if request.headers.get("Content-Encoding", "identity").lower() != "identity":
        raise ControlError("unsupported_encoding", 415)
    if request.content_length is not None and request.content_length > limit:
        raise ControlError("body_too_large", 413)
    data = bytearray()
    async for chunk in request.content.iter_chunked(4096):
        data.extend(chunk)
        if len(data) > limit:
            raise ControlError("body_too_large", 413)
    return bytes(data)


async def _json(request: web.Request) -> dict:
    if request.content_type != "application/json":
        raise ControlError("invalid_content_type", 415)
    try:
        return json.loads(
            (await _read(request, CONTROL_LIMIT)).decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_invalid_constant,
        )
    except (ValueError, RecursionError):
        raise ControlError("invalid_json") from None


def _error(code: str, status: int) -> web.Response:
    response = web.json_response({"error": code}, status=status)
    response.force_close()
    return response


@web.middleware
async def _bounded(request: web.Request, handler):
    app = request.app
    if app[ACTIVE][0] >= CONCURRENCY:
        return _error("busy", 503)
    app[ACTIVE][0] += 1
    try:
        async with asyncio.timeout(REQUEST_TIMEOUT):
            response = await handler(request)
            return response
    except ControlError as error:
        return _error(error.code, error.status)
    except asyncio.TimeoutError:
        return _error("timeout", 408)
    except web.HTTPException as error:
        return _error("unsupported_request", error.status)
    except (ConnectionError, OSError):
        # A disconnected peer is not a completed response.
        raise
    except Exception:
        return _error("internal_error", 500)
    finally:
        app[ACTIVE][0] -= 1


@web.middleware
async def _authorize(request: web.Request, handler):
    supplied = request.headers.getall("Authorization", [])
    enrollment = request.app[SETTINGS]
    expected = "Bearer " + enrollment.token
    if len(supplied) != 1 or not hmac.compare_digest(
        supplied[0].encode("utf-8"), expected.encode("ascii")
    ):
        raise ControlError("unauthorized", 401)
    if request.query_string:
        raise ControlError("invalid_request")
    if "display_id" in request.match_info and request.match_info["display_id"] != enrollment.display_id:
        raise ControlError("unknown_display", 404)
    return await handler(request)


async def _health(request: web.Request) -> web.Response:
    return web.json_response({"api_version": API_VERSION, "ready": True})


async def _displays(request: web.Request) -> web.Response:
    return web.json_response({"displays": [request.app[SETTINGS].descriptor()]})


async def _status(request: web.Request) -> web.Response:
    return web.json_response({
        **request.app[SETTINGS].descriptor(),
        **request.app[STATE].status(),
        **({"tls": request.app[TLS_STATUS]()} if request.app.get(TLS_STATUS) else {}),
    })


async def _mutate(request: web.Request) -> web.Response:
    op = "set" if request.method == "PUT" else "clear"
    receipt = request.app[STATE].mutate(op, await _json(request))
    return web.json_response(receipt.as_dict())


async def _rotation_bundle(request: web.Request) -> web.Response:
    # Never make a trust offer over a plaintext transport, even in lab mode.
    transport = request.transport
    if transport is None or transport.get_extra_info("ssl_object") is None:
        raise ControlError("not_available", 404)
    provider = request.app.get(TLS_ROTATION_BUNDLE)
    bundle = provider() if provider else None
    if bundle is None:
        raise ControlError("not_available", 404)
    return web.json_response({"ca_certificate": bundle})


async def _rotation_exchange(request: web.Request) -> web.Response:
    transport = request.transport
    exchange = request.app.get(ROTATION_EXCHANGE)
    if (transport is None or transport.get_extra_info("ssl_object") is None or exchange is None):
        raise ControlError("not_available", 404)
    if request.method == "GET":
        operation = exchange.identity if request.path.endswith('/identity') else exchange.challenge
        value = await asyncio.to_thread(operation)
        if value is None:
            raise ControlError("not_available", 404)
        return web.json_response(value)
    name = request.match_info["message_type"]
    if name not in ("registration", "acknowledgment"):
        raise ControlError("unknown_operation", 404)
    await asyncio.to_thread(exchange.publish, name, await _json(request))
    return web.json_response({"accepted": True})


async def _poll(request: web.Request) -> web.StreamResponse:
    enrollment = request.app[SETTINGS]
    peer = request.transport.get_extra_info("peername") if request.transport else None
    # Do not trust X-Forwarded-For, Host, or body-supplied identity.
    if not peer or peer[0] != enrollment.source:
        raise ControlError("forbidden", 403)
    if request.query_string:
        raise ControlError("invalid_request")
    await _read(request, DEVICE_LIMIT)
    state = request.app[STATE]
    revision, payload = state.snapshot()
    response = web.Response(body=payload, content_type=CONTENT_TYPE)
    # A short-lived connection permits on-demand gateway diversion to end on
    # the next device poll without a lingering HTTP keep-alive NAT mapping.
    response.force_close()
    # Only record a completed local response, never claim physical rendering.
    await response.prepare(request)
    await response.write_eof()
    state.record_served(revision)
    return response


async def _discard_expired(app: web.Application):
    async def tick():
        while True:
            app[STATE].expire()
            await asyncio.sleep(0.5)
    task = asyncio.create_task(tick())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


def make_apps(enrollment: Enrollment, state: DisplayState | None = None, *, tls_status=None,
              tls_rotation_bundle=None, rotation_exchange=None):
    """Create distinct apps with shared bounded state; never create a route."""
    state = state if state is not None else DisplayState()
    control = web.Application(middlewares=[_bounded, _authorize], client_max_size=CONTROL_LIMIT)
    data = web.Application(middlewares=[_bounded], client_max_size=DEVICE_LIMIT)
    for app in (control, data):
        app[SETTINGS] = enrollment
        app[STATE] = state
        app[ACTIVE] = [0]
    if tls_status is not None:
        control[TLS_STATUS] = tls_status
    if tls_rotation_bundle is not None:
        control[TLS_ROTATION_BUNDLE] = tls_rotation_bundle
    if rotation_exchange is not None:
        control[ROTATION_EXCHANGE] = rotation_exchange
    control.cleanup_ctx.append(_discard_expired)
    control.router.add_get("/v1/health", _health, allow_head=False)
    control.router.add_get("/v1/displays", _displays, allow_head=False)
    base = "/v1/displays/{display_id}"
    control.router.add_get(base, _status, allow_head=False)
    control.router.add_get(base + "/rotation/ca", _rotation_bundle, allow_head=False)
    control.router.add_get(base + "/rotation/challenge", _rotation_exchange, allow_head=False)
    control.router.add_get(base + "/rotation/identity", _rotation_exchange, allow_head=False)
    control.router.add_put(base + "/rotation/{message_type}", _rotation_exchange)
    control.router.add_put(base + "/message", _mutate)
    control.router.add_delete(base + "/message", _mutate)
    data.router.add_post("/v2/flights", _poll)
    return control, data

