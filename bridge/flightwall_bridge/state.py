"""Bounded in-memory control state for one enrolled display."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID, uuid4

from .protocol import encode_empty, encode_message

MIN_TTL = 10
MAX_TTL = 3600
RETRY_WINDOW = 120
MAX_OPERATIONS = 128
CONTACT_TIMEOUT = 35
DELIVERY_GRACE = 120
EMPTY = encode_empty()


class ControlError(Exception):
    """Sanitized error with a stable code and HTTP status."""

    def __init__(self, code: str, status: int = 400):
        self.code = code
        self.status = status
        super().__init__(code)


def valid_uuid(value: object) -> bool:
    if type(value) is not str:
        return False
    try:
        return str(UUID(value, version=4)) == value
    except ValueError:
        return False


@dataclass(frozen=True)
class Receipt:
    epoch: str
    revision: int

    def as_dict(self) -> dict:
        return {"epoch": self.epoch, "revision": self.revision}


@dataclass(frozen=True)
class _Operation:
    digest: bytes
    expires: float
    receipt: Receipt


class DisplayState:
    """Synchronous atomic transitions, called on a single event loop."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self.epoch = str(uuid4())
        self.revision = 0
        self._payload = EMPTY
        self._deadline: float | None = None
        self._delivery_deadline: float | None = None
        self._current_delivered = False
        self._last_contact: float | None = None
        self._last_served: int | None = None
        self._operations: dict[str, _Operation] = {}
        self._digest_key = secrets.token_bytes(32)

    def expire(self) -> None:
        now = self._clock()
        if self._deadline is not None and (
            now >= self._delivery_deadline
            or (now >= self._deadline and self._current_delivered)
        ):
            self.revision += 1
            self._deadline = None
            self._delivery_deadline = None
            self._current_delivered = False
            self._payload = EMPTY
        for key, op in tuple(self._operations.items()):
            if now >= op.expires:
                del self._operations[key]

    def status(self) -> dict:
        self.expire()
        now = self._clock()
        age = None if self._last_contact is None else max(0, now - self._last_contact)
        return {
            "epoch": self.epoch,
            "revision": self.revision,
            "desired_state": "message" if self._deadline is not None else "idle",
            "remaining_seconds": (
                max(0, self._deadline - now) if self._deadline is not None else 0
            ),
            "routing_remaining_seconds": (
                min(MAX_TTL, max(0, (self._deadline if self._current_delivered
                                      else self._delivery_deadline) - now))
                if self._deadline is not None else 0
            ),
            "delivery_pending": self._deadline is not None and not self._current_delivered,
            "last_served_revision": self._last_served,
            "contact_age_seconds": age,
            "device_online": age is not None and age <= CONTACT_TIMEOUT,
        }

    def snapshot(self) -> tuple[int, bytes]:
        self.expire()
        return self.revision, self._payload

    def record_served(self, revision: int) -> None:
        self._last_contact = self._clock()
        self.expire()
        if revision == self.revision and self._deadline is not None:
            self._current_delivered = True
        # Concurrent responses can complete out of order.
        if self._last_served is None or revision > self._last_served:
            self._last_served = revision

    def mutate(self, operation: str, body: object) -> Receipt:
        self.expire()
        if operation not in {"set", "clear"} or type(body) is not dict:
            raise ControlError("invalid_request")
        required = {"epoch", "expected_revision", "operation_id"}
        optional: set[str] = set()
        if operation == "set":
            required |= {"line1", "ttl_seconds"}
            optional = {"line2", "headline"}
        if not required <= body.keys() or body.keys() - required - optional:
            raise ControlError("invalid_request")
        epoch = body["epoch"]
        expected_revision = body["expected_revision"]
        operation_id = body["operation_id"]
        if (
            not valid_uuid(epoch) or not valid_uuid(operation_id)
            or type(expected_revision) is not int or expected_revision < 0
        ):
            raise ControlError("invalid_request")
        if epoch != self.epoch:
            raise ControlError("epoch_conflict", 409)

        payload = EMPTY
        ttl = None
        if operation == "set":
            ttl = body["ttl_seconds"]
            if type(ttl) is not int or not MIN_TTL <= ttl <= MAX_TTL:
                raise ControlError("invalid_ttl")
            try:
                payload = encode_message(
                    body["line1"], body.get("line2"),
                    fixture_id=(self.revision % 999) + 1,
                    **({"headline": body["headline"]} if "headline" in body else {}),
                )
            except ValueError:
                raise ControlError("invalid_text") from None

        # Retain only keyed digests and receipts, never prior message text.
        digest = hmac.new(
            self._digest_key,
            json.dumps([operation, body], sort_keys=True, separators=(",", ":")).encode(),
            hashlib.sha256,
        ).digest()
        old = self._operations.get(operation_id)
        if old is not None:
            if not hmac.compare_digest(old.digest, digest):
                raise ControlError("operation_conflict", 409)
            return old.receipt
        if expected_revision != self.revision:
            raise ControlError("revision_conflict", 409)
        if len(self._operations) >= MAX_OPERATIONS:
            raise ControlError("operation_capacity", 429)
        now = self._clock()
        self.revision += 1
        self._payload = payload
        self._deadline = now + ttl if ttl is not None else None
        self._delivery_deadline = self._deadline + DELIVERY_GRACE if ttl is not None else None
        self._current_delivered = False
        receipt = Receipt(self.epoch, self.revision)
        self._operations[operation_id] = _Operation(
            digest, now + RETRY_WINDOW, receipt
        )
        return receipt
