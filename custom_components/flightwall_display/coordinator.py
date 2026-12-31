"""Refresh sanitized status from the local bridge."""
from datetime import timedelta
import hashlib
import logging
import ssl

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import CoreState, HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryError, HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .client import (
    BridgeClient, BridgeAuthError, BridgeError, additive_rotation_context, bridge_tls_context,
    replacement_rotation_context, single_ca_context,
)
from .const import CONF_CA_CERTIFICATE, CONF_DISPLAY_ID, CONF_ENDPOINT, CONF_TOKEN, DOMAIN
from .rotation_identity import RotationIdentity, _stored_record_matches

_LOGGER = logging.getLogger(__name__)


class FlightWallCoordinator(DataUpdateCoordinator[dict]):
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, tls_context=None, rotation_store=None):
        super().__init__(
            hass, _LOGGER, config_entry=entry, name=DOMAIN,
            update_interval=timedelta(seconds=10),
        )
        self.client = BridgeClient(
            async_get_clientsession(hass), entry.data[CONF_ENDPOINT], entry.data[CONF_TOKEN], tls_context
        )
        # Only explicitly supplied local CA roots are reported. With system
        # trust or HTTP there is no single configured local trust bundle.
        self.trusted_ca_sha256 = (
            sorted(hashlib.sha256(cert).hexdigest()
                   for cert in tls_context.get_ca_certs(binary_form=True))
            if tls_context is not None else None
        )
        self.display_id = entry.data[CONF_DISPLAY_ID]
        self._entry = entry
        self._rotation_store = rotation_store
        self._current_ca = entry.data.get(CONF_CA_CERTIFICATE, "")
        # A manually configured two-root bundle is never pruned automatically.
        self._rotation_base = None
        self._rotation_identity = RotationIdentity(hass, entry.entry_id, self.display_id)
        self._rotation_registered = False
        self._rotation_identity_state = None

    async def _register_rotation_identity(self, status):
        """Register in the background using the already trusted connection."""
        tls = status.get("tls") or {}
        roots = tls.get("trusted_ca_sha256")
        if (self._rotation_registered or self.trusted_ca_sha256 is None or
                len(self.trusted_ca_sha256) != 1 or roots != self.trusted_ca_sha256 or
                tls.get("reload_ok") is not True or tls.get("active_ca_sha256") != roots[0] or
                not tls.get("leaf_sha256")):
            return
        snapshot = dict(self._entry.data)
        peer = await self.client.verified_peer_leaf_sha256()
        if peer != tls["leaf_sha256"]:
            return
        fresh = await self.client.status(self.display_id)
        fresh_tls = fresh.get("tls") or {}
        if (fresh.get("epoch") != status.get("epoch") or
                any(fresh_tls.get(key) != tls.get(key) for key in
                    ("reload_ok", "trusted_ca_sha256", "active_ca_sha256", "leaf_sha256")) or
                self._entry.data != snapshot):
            return
        try:
            registration = await self._rotation_identity.async_registration(roots[0])
        except (HomeAssistantError, OSError, ValueError):
            self._rotation_identity_state = "unavailable"
            raise
        fresh = await self.client.status(self.display_id)
        fresh_tls = fresh.get("tls") or {}
        if (fresh.get("epoch") != status.get("epoch") or
                any(fresh_tls.get(key) != tls.get(key) for key in
                    ("reload_ok", "trusted_ca_sha256", "active_ca_sha256", "leaf_sha256")) or
                self._entry.data != snapshot):
            return
        pinned = await self.client.rotation_identity(self.display_id)
        if pinned is None:
            submitted = await self.client.rotation_submit(self.display_id, "registration", registration)
            self._rotation_identity_state = "pending" if submitted else None
        elif pinned != registration["public_key"]:
            self._rotation_identity_state = "mismatch"
        else:
            self._rotation_identity_state = "registered"
            self._rotation_registered = True

    async def _acknowledge_rotation(self, status, verified_leaf, verified_ca):
        if (not verified_leaf or not verified_ca or self._rotation_store is None or
                self._rotation_base is None):
            return
        challenge = await self.client.rotation_challenge(self.display_id)
        if challenge is None:
            return
        tls = status.get("tls") or {}
        snapshot = dict(self._entry.data)
        saved_trust = {"endpoint": snapshot[CONF_ENDPOINT], "display_id": self.display_id,
                       "base_ca": self._rotation_base, "ca_certificate": self._current_ca}
        if not await self.hass.async_add_executor_job(
                _stored_record_matches, self._rotation_store.path, self._rotation_store.key, saved_trust):
            self._rotation_identity_state = "unavailable"
            return
        observation = {"display_id": self.display_id, "bridge_epoch": status.get("epoch"),
                       "roots": self.trusted_ca_sha256, "active_ca_sha256": verified_ca,
                       "leaf_sha256": verified_leaf}

        def current():
            if (self._entry.data != snapshot or self.trusted_ca_sha256 != tls.get("trusted_ca_sha256") or
                    self.hass.state is CoreState.stopping):
                return None
            return observation

        try:
            evidence = await self._rotation_identity.async_sign(challenge, current)
        except (HomeAssistantError, OSError, ValueError):
            self._rotation_identity_state = "unavailable"
            raise
        if not await self.hass.async_add_executor_job(
                _stored_record_matches, self._rotation_store.path, self._rotation_store.key, saved_trust):
            self._rotation_identity_state = "unavailable"
            return
        pinned = await self.client.rotation_identity(self.display_id)
        if pinned != evidence["public_key"]:
            self._rotation_identity_state = "mismatch" if pinned is not None else "pending"
            return
        self._rotation_identity_state = "registered"
        self._rotation_registered = True
        await self.client.rotation_submit(self.display_id, "acknowledgment", {"challenge": challenge, **evidence})

    async def _adopt_retired_ca(self, status):
        """Persist the new single root only after it authenticates the bridge."""
        tls = status.get("tls") or {}
        roots = tls.get("trusted_ca_sha256")
        if (self._rotation_base is None or self.trusted_ca_sha256 is None or
                len(self.trusted_ca_sha256) != 2 or type(roots) is not list or len(roots) != 1 or
                roots[0] == self._rotation_base or roots[0] not in self.trusted_ca_sha256 or
                tls.get("reload_ok") is not True or tls.get("active_ca_sha256") != roots[0] or
                not tls.get("leaf_sha256")):
            return
        snapshot = dict(self._entry.data)
        context = await self.hass.async_add_executor_job(
            single_ca_context, snapshot[CONF_ENDPOINT], self._current_ca, roots[0])
        peer = await self.client.verified_peer_leaf_sha256(context)
        if peer != tls["leaf_sha256"]:
            return
        client = BridgeClient(async_get_clientsession(self.hass), snapshot[CONF_ENDPOINT],
                              snapshot[CONF_TOKEN], context)
        fresh = await client.status(self.display_id)
        fresh_tls = fresh.get("tls") or {}
        if (fresh.get("epoch") != status.get("epoch") or
                any(fresh_tls.get(key) != tls.get(key) for key in
                    ("reload_ok", "trusted_ca_sha256", "active_ca_sha256", "leaf_sha256")) or
                self._entry.data != snapshot or self.hass.state is CoreState.stopping):
            return
        new_pem = ssl.DER_cert_to_PEM_cert(context.get_ca_certs(binary_form=True)[0])
        self.hass.config_entries.async_update_entry(
            self._entry, data={**snapshot, CONF_CA_CERTIFICATE: new_pem})
        self.client = client
        self.trusted_ca_sha256 = roots
        self._current_ca = new_pem
        self._rotation_base = None

    async def _adopt_rotation_offer(self, status):
        """Persist an additive overlap before using it; never change entry credentials."""
        tls = status.get("tls") or {}
        roots = tls.get("trusted_ca_sha256")
        current = self.trusted_ca_sha256
        if (self._rotation_store is None or self.trusted_ca_sha256 is None
                or self.hass.state is CoreState.stopping
                or len(current) not in (1, 2) or type(roots) is not list
                or len(roots) != 2 or tls.get("reload_ok") is not True):
            return
        retry = len(current) == 2
        base = self._rotation_base if retry else current[0]
        if (base is None or base not in current or base not in roots or
                tls.get("active_ca_sha256") != base or (retry and current == roots)):
            return
        snapshot = dict(self._entry.data)
        if retry:
            # Verify the active leaf against the original CA alone before
            # replacing a previously saved, but abandoned, candidate.
            anchor_context = await self.hass.async_add_executor_job(
                single_ca_context, snapshot[CONF_ENDPOINT], self._current_ca, base
            )
            peer = await self.client.verified_peer_leaf_sha256(anchor_context)
            if not peer or peer != tls.get("leaf_sha256"):
                raise ValueError("original CA did not authenticate the bridge")
        offer = await self.client.rotation_offer(
            self.display_id, self._current_ca, retry_anchor=base if retry else None
        )
        if offer is None:
            return
        if retry:
            context = await self.hass.async_add_executor_job(
                replacement_rotation_context, snapshot[CONF_ENDPOINT], self._current_ca, offer, base
            )
        else:
            context = await self.hass.async_add_executor_job(
                additive_rotation_context, snapshot[CONF_ENDPOINT], self._current_ca, offer
            )
        fingerprints = sorted(hashlib.sha256(cert).hexdigest()
                              for cert in context.get_ca_certs(binary_form=True))
        if fingerprints != roots:
            raise ValueError("rotation offer does not match bridge trust")
        client = BridgeClient(async_get_clientsession(self.hass), snapshot[CONF_ENDPOINT],
                              snapshot[CONF_TOKEN], context)
        fresh = await client.status(self.display_id)
        fresh_tls = fresh.get("tls") or {}
        if (fresh_tls.get("reload_ok") is not True or
                fresh_tls.get("trusted_ca_sha256") != roots or
                fresh_tls.get("active_ca_sha256") != base or
                fresh.get("epoch") != status.get("epoch") or
                not tls.get("leaf_sha256") or fresh_tls.get("leaf_sha256") != tls.get("leaf_sha256") or
                self._entry.data != snapshot):
            raise ValueError("rotation state changed during adoption")
        record = {
            "endpoint": snapshot[CONF_ENDPOINT], "display_id": self.display_id,
            "base_ca": base, "ca_certificate": offer,
        }
        await self._rotation_store.async_save(record)
        if (self.hass.state is CoreState.stopping or not await self.hass.async_add_executor_job(
                _stored_record_matches, self._rotation_store.path, self._rotation_store.key, record)):
            raise ValueError("rotation trust was not saved")
        if self.hass.state is CoreState.stopping or self._entry.data != snapshot:
            return
        self.client = client
        self.trusted_ca_sha256 = fingerprints
        self._current_ca = offer
        self._rotation_base = base

    async def _async_update_data(self):
        try:
            status = await self.client.status(self.display_id)
            tls = status.get("tls") or {}
            roots = tls.get("trusted_ca_sha256")
            try:
                await self._register_rotation_identity(status)
                await self._adopt_rotation_offer(status)
                await self._adopt_retired_ca(status)
            except (BridgeError, HomeAssistantError, OSError, ValueError):
                _LOGGER.warning("FlightWall CA overlap could not be adopted; retaining current trust")
            verified_leaf = None
            verified_active_ca = None
            if (tls.get("reload_ok") is True and type(roots) is list and len(roots) == 2
                    and roots == self.trusted_ca_sha256 and tls.get("leaf_sha256")
                    and tls.get("active_ca_sha256") in roots):
                try:
                    active_context = await self.hass.async_add_executor_job(
                        single_ca_context, self._entry.data[CONF_ENDPOINT], self._current_ca,
                        tls["active_ca_sha256"]
                    )
                    peer = await self.client.verified_peer_leaf_sha256(active_context)
                except ValueError:
                    peer = None
                if peer == tls["leaf_sha256"]:
                    try:
                        fresh = await self.client.status(self.display_id)
                    except BridgeError:
                        fresh = None
                    fresh_tls = (fresh or {}).get("tls") or {}
                    if (fresh and fresh.get("epoch") == status.get("epoch") and
                            fresh_tls.get("reload_ok") is True and
                            all(fresh_tls.get(key) == tls.get(key) for key in
                                ("trusted_ca_sha256", "active_ca_sha256", "leaf_sha256"))):
                        verified_leaf = peer
                        verified_active_ca = tls["active_ca_sha256"]
            try:
                await self._acknowledge_rotation(status, verified_leaf, verified_active_ca)
            except (BridgeError, HomeAssistantError, OSError, ValueError):
                _LOGGER.warning("FlightWall CA rotation acknowledgment deferred")
            return {**status, "ha_verified_bridge_leaf_sha256": verified_leaf,
                    "ha_verified_active_ca_sha256": verified_active_ca,
                    "ha_rotation_identity": self._rotation_identity_state}
        except BridgeAuthError as err:
            raise ConfigEntryAuthFailed("FlightWall bridge rejected credentials") from err
        except BridgeError as err:
            raise UpdateFailed(str(err)) from err


async def async_create_coordinator(hass: HomeAssistant, entry: ConfigEntry) -> FlightWallCoordinator:
    try:
        context = await hass.async_add_executor_job(
            bridge_tls_context, entry.data[CONF_ENDPOINT], entry.data.get(CONF_CA_CERTIFICATE, "")
        )
        store = Store(hass, 1, f"{DOMAIN}_rotation_{entry.entry_id}", private=True,
                      atomic_writes=True)
        try:
            saved = await store.async_load()
        except (HomeAssistantError, OSError, ValueError):
            _LOGGER.warning("Could not load saved FlightWall rotation trust; retaining configured trust")
            saved = None
        restored = False
        if saved is not None and context is not None:
            try:
                roots = context.get_ca_certs(binary_form=True)
                if (type(saved) is not dict or set(saved) !=
                        {"endpoint", "display_id", "base_ca", "ca_certificate"} or
                        len(roots) != 1 or saved["endpoint"] != entry.data[CONF_ENDPOINT] or
                        saved["display_id"] != entry.data[CONF_DISPLAY_ID] or
                        saved["base_ca"] != hashlib.sha256(roots[0]).hexdigest()):
                    raise ValueError("saved rotation trust does not match entry")
                context = await hass.async_add_executor_job(
                    additive_rotation_context, entry.data[CONF_ENDPOINT],
                    entry.data.get(CONF_CA_CERTIFICATE, ""), saved["ca_certificate"]
                )
                restored = True
            except (ValueError, TypeError):
                _LOGGER.warning("Ignoring invalid or unrelated saved FlightWall rotation trust")
        coordinator = FlightWallCoordinator(hass, entry, context, store)
        if restored:
            coordinator._current_ca = saved["ca_certificate"]
            coordinator._rotation_base = saved["base_ca"]
        return coordinator
    except ValueError:
        raise ConfigEntryError("Invalid bridge connection configuration") from None


type FlightWallConfigEntry = ConfigEntry[FlightWallCoordinator]
