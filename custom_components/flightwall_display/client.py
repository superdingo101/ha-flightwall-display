"""Local bridge API client; no vendor connectivity or privileged operations."""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import re
import ssl
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import aiohttp

from .const import API_VERSION, FULL_ROW_WIDTH, HEADLINE_WIDTH, MAX_TTL, MIN_TTL

_LOCAL = tuple(ipaddress.IPv4Network(net) for net in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
))
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")
_TEXT = re.compile(rf"[A-Za-z0-9 ]{{1,{FULL_ROW_WIDTH}}}")
RESPONSE_LIMIT = 16384
CA_LIMIT = 8192
_CA_PEM = re.compile(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")


class BridgeError(Exception):
    """Safe local API failure; never includes URLs, input or response bodies."""


class BridgeAuthError(BridgeError):
    """The bridge rejected credentials."""


class BridgeConflict(BridgeError):
    """Another operation or restart invalidated the revision."""


class BridgeUnavailable(BridgeError):
    """A connection or response failed; mutation outcome may be unknown."""


class BridgeIncompatible(BridgeError):
    """Unexpected API version, schema or capabilities."""


def normalize_endpoint(value: str) -> str:
    """Accept explicit private numeric addresses; HTTP solely on loopback."""
    try:
        if type(value) is not str or not value or any(ch.isspace() for ch in value):
            raise ValueError
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("http", "https") or parsed.username is not None
            or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment or parsed.hostname is None
            or "?" in value or "#" in value or parsed.netloc.endswith(":")
        ):
            raise ValueError
        host = ipaddress.IPv4Address(parsed.hostname)
        if not any(host in net for net in _LOCAL):
            raise ValueError
        if parsed.scheme == "http" and not host.is_loopback:
            raise ValueError
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("Use HTTPS on a private IPv4 address, or HTTP on loopback only") from None
    return f"{parsed.scheme}://{host}" + (f":{port}" if port is not None else "")


def validate_token(value: str) -> str:
    if type(value) is not str or not _TOKEN.fullmatch(value):
        raise ValueError("Invalid bridge credential format")
    return value


def bridge_tls_context(endpoint: str, ca_certificate: str = "") -> ssl.SSLContext | None:
    """Construct an endpoint-specific trust store; never disable verification."""
    endpoint = normalize_endpoint(endpoint)
    if type(ca_certificate) is not str or len(ca_certificate) > CA_LIMIT:
        raise ValueError("Invalid bridge CA certificate")
    if not ca_certificate.strip():
        return None
    pem = ca_certificate.strip()
    certificates = _CA_PEM.findall(pem)
    if (not endpoint.startswith("https://") or not 1 <= len(certificates) <= 2
            or _CA_PEM.sub("", pem).strip()):
        raise ValueError("Use one or two PEM CA certificates with an HTTPS bridge")
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cadata=pem)
        # Reject duplicates and non-CA certificates instead of silently
        # accepting a smaller trust set than the user supplied.
        if len(context.get_ca_certs()) != len(certificates):
            raise ValueError
    except (ssl.SSLError, ValueError):
        raise ValueError("Invalid bridge CA certificate") from None
    return context


def additive_rotation_context(endpoint: str, current: str, offered: str) -> ssl.SSLContext:
    """Validate an overlapping replacement without removing existing trust.

    Callers must obtain the offer over the existing authenticated TLS channel.
    This helper neither installs nor authenticates the offer itself.
    """
    existing = bridge_tls_context(endpoint, current)
    replacement = bridge_tls_context(endpoint, offered)
    if existing is None or replacement is None:
        raise ValueError("Explicit local CA trust is required for automatic rotation")
    before = set(existing.get_ca_certs(binary_form=True))
    after = set(replacement.get_ca_certs(binary_form=True))
    if len(before) != 1 or len(after) != 2 or not before < after:
        raise ValueError("Rotation must retain the current CA and add exactly one CA")
    return replacement


def replacement_rotation_context(endpoint: str, current: str, offered: str, anchor: str) -> ssl.SSLContext:
    """Replace an abandoned candidate while retaining the original trusted CA."""
    existing = bridge_tls_context(endpoint, current)
    replacement = bridge_tls_context(endpoint, offered)
    if existing is None or replacement is None or type(anchor) is not str:
        raise ValueError("Explicit rotation trust is required")
    before = {hashlib.sha256(cert).hexdigest() for cert in existing.get_ca_certs(binary_form=True)}
    after = {hashlib.sha256(cert).hexdigest() for cert in replacement.get_ca_certs(binary_form=True)}
    if len(before) != 2 or len(after) != 2 or anchor not in before & after or before == after:
        raise ValueError("Rotation retry must retain the original CA and replace one candidate")
    return replacement


def single_ca_context(endpoint: str, bundle: str, fingerprint: str) -> ssl.SSLContext:
    """Build a verified context for exactly one CA already in the bundle."""
    full = bridge_tls_context(endpoint, bundle)
    if full is None or type(fingerprint) is not str or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None:
        raise ValueError("Invalid explicit CA trust")
    matches = [pem for pem in _CA_PEM.findall(bundle)
               if hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest() == fingerprint]
    if len(matches) != 1:
        raise ValueError("Active CA is not in explicit trust")
    selected = bridge_tls_context(endpoint, matches[0])
    if selected is None or len(selected.get_ca_certs(binary_form=True)) != 1:
        raise ValueError("Invalid active CA")
    return selected


def normalize_lines(line1, line2=None) -> tuple[str, str | None]:
    """Validate the original ASCII input, then uppercase for the unchanged bridge API."""
    # Validate before uppercasing so non-ASCII case expansions cannot bypass
    # the character or original length limits (e.g. ß -> SS).
    if type(line1) is not str or not _TEXT.fullmatch(line1) or not line1.strip():
        raise ValueError("Line 1 requires 1-20 ASCII letters, digits or spaces")
    if line2 is not None and line2 != "" and (
        type(line2) is not str or not _TEXT.fullmatch(line2) or not line2.strip()
    ):
        raise ValueError("Line 2 requires 1-20 ASCII letters, digits or spaces")
    return line1.upper(), line2.upper() if line2 is not None else None


def normalize_headline(value: str) -> str:
    """Accept only the conservative, tested-size ASCII heading."""
    if (type(value) is not str or len(value) > HEADLINE_WIDTH
            or not _TEXT.fullmatch(value) or not value.strip()):
        raise ValueError(f"Headline requires 1-{HEADLINE_WIDTH} ASCII letters, digits or spaces")
    return value.upper()


def _uuid(value) -> bool:
    if type(value) is not str:
        return False
    try:
        return str(UUID(value, version=4)) == value
    except ValueError:
        return False


def _revision(value):
    return type(value) is int and value >= 0


def _age(value):
    return type(value) in (float, int) and 0 <= value <= 1e20 and math.isfinite(value)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError


def _descriptor(value):
    if type(value) is not dict or not _uuid(value.get("id")):
        raise BridgeIncompatible("Invalid display identity")
    if type(value.get("label")) is not str or not 1 <= len(value["label"]) <= 64:
        raise BridgeIncompatible("Invalid display label")
    cap = value.get("capabilities")
    if (
        value.get("model") != "FlightWall Mini"
        or value.get("tested_firmware") != "4.2.6"
        or type(cap) is not dict
        or cap.get("profile") != "no_logo_three_line"
        or ("headline_width" in cap and (type(cap["headline_width"]) is not int
                                           or cap["headline_width"] != HEADLINE_WIDTH))
        or type(cap.get("full_row_width")) is not int
        or cap["full_row_width"] != FULL_ROW_WIDTH
        or cap.get("glyphs") != "uppercase_ascii_digits_space"
        or cap.get("local_only") is not True
        or type(cap.get("min_ttl_seconds")) is not int
        or type(cap.get("max_ttl_seconds")) is not int
        or cap["min_ttl_seconds"] != MIN_TTL
        or cap["max_ttl_seconds"] != MAX_TTL
    ):
        raise BridgeIncompatible("Unsupported display capabilities")
    return value


class BridgeClient:
    def __init__(self, session: aiohttp.ClientSession, endpoint: str, token: str, tls_context: ssl.SSLContext | None = None):
        self._session = session
        self._endpoint = normalize_endpoint(endpoint)
        self._token = validate_token(token)
        if tls_context is not None and (tls_context.verify_mode != ssl.CERT_REQUIRED or not tls_context.check_hostname or not self._endpoint.startswith("https://")):
            raise ValueError("Bridge TLS verification must remain enabled")
        self._tls_context = tls_context

    async def verified_peer_leaf_sha256(self, tls_context: ssl.SSLContext | None = None) -> str | None:
        """Observe a fresh CA- and hostname-verified TLS handshake, without HTTP."""
        context = self._tls_context if tls_context is None else tls_context
        if (context is None or not self._endpoint.startswith("https://") or
                context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname):
            return None
        endpoint = urlsplit(self._endpoint)
        writer = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(endpoint.hostname, endpoint.port or 443,
                                        ssl=context, server_hostname=endpoint.hostname),
                timeout=8,
            )
            tls = writer.get_extra_info("ssl_object")
            peer = tls.getpeercert(binary_form=True) if tls is not None else None
            return hashlib.sha256(peer).hexdigest() if peer else None
        except (OSError, ValueError, asyncio.TimeoutError):
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=2)
                except (OSError, asyncio.TimeoutError):
                    pass

    async def _request(self, method, path, body=None, *, optional_not_found=False) -> dict | None:
        try:
            async with self._session.request(
                method,
                self._endpoint + path,
                headers={"Authorization": "Bearer " + self._token, "Accept": "application/json"},
                json=body,
                timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=False,
                ssl=self._tls_context if self._tls_context is not None else True,
                auto_decompress=False,
            ) as response:
                if response.status in (401, 403):
                    raise BridgeAuthError("Bridge authorization rejected")
                if response.status == 409:
                    raise BridgeConflict("Bridge state changed; retry as a new action")
                if response.status == 404:
                    if optional_not_found:
                        return None
                    raise BridgeIncompatible("Display or API not found")
                if response.status == 429:
                    raise BridgeError("Bridge operation rate limit reached")
                if response.status >= 500:
                    raise BridgeUnavailable("Bridge unavailable; action outcome may be unknown")
                if response.status != 200:
                    raise BridgeError("Bridge rejected the request")
                if response.content_type != "application/json" or response.headers.get("Content-Encoding", "identity") != "identity":
                    raise BridgeIncompatible("Unexpected bridge response format")
                if response.content_length is not None and response.content_length > RESPONSE_LIMIT:
                    raise BridgeIncompatible("Bridge response too large")
                data = bytearray()
                async for chunk in response.content.iter_chunked(4096):
                    data.extend(chunk)
                    if len(data) > RESPONSE_LIMIT:
                        raise BridgeIncompatible("Bridge response too large")
                result = json.loads(data, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
                if type(result) is not dict:
                    raise BridgeIncompatible("Unexpected bridge response schema")
                return result
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            raise BridgeUnavailable("Bridge unreachable; action outcome may be unknown") from None
        except (ValueError, RecursionError):
            raise BridgeIncompatible("Invalid bridge response") from None

    async def discover(self) -> dict:
        health = await self._request("GET", "/v1/health")
        if type(health.get("api_version")) is not int or health["api_version"] != API_VERSION or health.get("ready") is not True:
            raise BridgeIncompatible("Unsupported bridge API")
        result = await self._request("GET", "/v1/displays")
        displays = result.get("displays")
        if type(displays) is not list or len(displays) != 1:
            raise BridgeIncompatible("This test integration requires exactly one enrolled display")
        return _descriptor(displays[0])

    async def rotation_identity(self, display_id: str) -> str | None:
        """Read the certificate service's pinned public HA identity."""
        if not _uuid(display_id) or self._tls_context is None:
            raise BridgeIncompatible("Explicit verified trust is required for CA rotation")
        result = await self._request("GET", f"/v1/displays/{display_id}/rotation/identity",
                                     optional_not_found=True)
        if result is None:
            return None
        if (set(result) != {"public_key"} or type(result["public_key"]) is not str or
                re.fullmatch(r"[A-Za-z0-9_-]{43}", result["public_key"]) is None):
            raise BridgeIncompatible("Invalid HA rotation identity")
        return result["public_key"]

    async def rotation_challenge(self, display_id: str) -> dict | None:
        """Read an optional challenge only through the enrolled TLS channel."""
        if not _uuid(display_id) or self._tls_context is None:
            raise BridgeIncompatible("Explicit verified trust is required for CA rotation")
        return await self._request("GET", f"/v1/displays/{display_id}/rotation/challenge",
                                   optional_not_found=True)

    async def rotation_submit(self, display_id: str, kind: str, payload: dict) -> bool:
        """Send a bounded registration or signed acknowledgment over verified TLS."""
        if (not _uuid(display_id) or self._tls_context is None or
                kind not in ("registration", "acknowledgment") or type(payload) is not dict):
            raise BridgeIncompatible("Invalid CA rotation message")
        result = await self._request("PUT", f"/v1/displays/{display_id}/rotation/{kind}",
                                     payload, optional_not_found=True)
        if result is None:
            return False
        if result != {"accepted": True}:
            raise BridgeIncompatible("Invalid CA rotation response")
        return True

    async def rotation_offer(self, display_id: str, current_ca: str, *, retry_anchor: str | None = None) -> str | None:
        """Fetch a bounded overlap through the existing explicitly trusted TLS connection."""
        if not _uuid(display_id):
            raise BridgeIncompatible("Invalid display identity")
        try:
            current_context = await asyncio.to_thread(bridge_tls_context, self._endpoint, current_ca)
        except ValueError:
            raise BridgeIncompatible("Explicit current trust required for CA rotation") from None
        if (self._tls_context is None or current_context is None
                or set(self._tls_context.get_ca_certs(binary_form=True)) !=
                   set(current_context.get_ca_certs(binary_form=True))):
            raise BridgeIncompatible("Explicit current trust required for CA rotation")
        result = await self._request("GET", f"/v1/displays/{display_id}/rotation/ca",
                                     optional_not_found=True)
        if result is None:
            return None
        if set(result) != {"ca_certificate"} or type(result["ca_certificate"]) is not str:
            raise BridgeIncompatible("Invalid CA rotation offer")
        try:
            if retry_anchor is None:
                await asyncio.to_thread(additive_rotation_context, self._endpoint, current_ca,
                                        result["ca_certificate"])
            else:
                await asyncio.to_thread(replacement_rotation_context, self._endpoint, current_ca,
                                        result["ca_certificate"], retry_anchor)
        except ValueError:
            raise BridgeIncompatible("Invalid CA rotation offer") from None
        return result["ca_certificate"]

    async def status(self, display_id: str) -> dict:
        if not _uuid(display_id):
            raise BridgeIncompatible("Invalid display identity")
        result = _descriptor(await self._request("GET", "/v1/displays/" + display_id))
        epoch, revision = result.get("epoch"), result.get("revision")
        served, age = result.get("last_served_revision"), result.get("contact_age_seconds")
        remaining = result.get("remaining_seconds")
        if (
            result["id"] != display_id or not _uuid(epoch) or not _revision(revision)
            or result.get("desired_state") not in ("idle", "message")
            or not _age(remaining) or remaining > MAX_TTL
            or (served is not None and (not _revision(served) or served > revision))
            or (age is not None and not _age(age))
            or type(result.get("device_online")) is not bool
            or ("delivery_pending" in result and type(result["delivery_pending"]) is not bool)
        ):
            raise BridgeIncompatible("Invalid bridge status")
        tls = result.get("tls")
        if "tls" in result and (
            type(tls) is not dict or type(tls.get("reload_ok")) is not bool
            or any(type(tls.get(key)) is not int or not 0 < tls[key] <= 253402300799
                   for key in ("leaf_expires_at", "ca_expires_at"))
        ):
            raise BridgeIncompatible("Invalid bridge TLS diagnostics")
        if tls and "trusted_ca_sha256" in tls:
            fingerprints = tls["trusted_ca_sha256"]
            if (type(fingerprints) is not list or not 1 <= len(fingerprints) <= 2
                    or any(type(item) is not str or re.fullmatch(r"[0-9a-f]{64}", item) is None
                           for item in fingerprints)
                    or fingerprints != sorted(set(fingerprints))):
                raise BridgeIncompatible("Invalid bridge TLS diagnostics")
        if tls and "active_ca_sha256" in tls:
            active = tls["active_ca_sha256"]
            if (type(active) is not str or re.fullmatch(r"[0-9a-f]{64}", active) is None
                    or active not in tls.get("trusted_ca_sha256", [])):
                raise BridgeIncompatible("Invalid bridge TLS diagnostics")
        if tls and "leaf_sha256" in tls:
            leaf = tls["leaf_sha256"]
            if type(leaf) is not str or re.fullmatch(r"[0-9a-f]{64}", leaf) is None:
                raise BridgeIncompatible("Invalid bridge TLS diagnostics")
        return result

    async def _mutate(self, display_id, method, fields):
        # Never retry a failed mutation blindly; fresh status is always read first.
        status = await self.status(display_id)
        if "headline" in fields and status["capabilities"].get("headline_width") != HEADLINE_WIDTH:
            raise BridgeIncompatible("The bridge does not support custom message headlines")
        body = {
            "epoch": status["epoch"],
            "expected_revision": status["revision"],
            "operation_id": str(uuid4()),
            **fields,
        }
        receipt = await self._request(method, f"/v1/displays/{display_id}/message", body)
        if receipt.get("epoch") != status["epoch"] or not _revision(receipt.get("revision")) or receipt["revision"] != status["revision"] + 1:
            raise BridgeIncompatible("Invalid bridge receipt; action outcome may be unknown")
        return receipt

    async def show(self, display_id, line1, line2, duration, *, headline=None):
        line1, line2 = normalize_lines(line1, line2)
        if type(duration) is not int or not MIN_TTL <= duration <= MAX_TTL:
            raise ValueError("Duration must be an integer from 10 to 3600 seconds")
        fields = {"line1": line1, "line2": line2, "ttl_seconds": duration}
        if headline is not None:
            fields["headline"] = normalize_headline(headline)
        return await self._mutate(display_id, "PUT", fields)

    async def clear(self, display_id):
        return await self._mutate(display_id, "DELETE", {})
