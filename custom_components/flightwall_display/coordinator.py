"""Refresh sanitized status from the local bridge."""
from datetime import timedelta
import hashlib
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryError
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .client import BridgeClient, BridgeAuthError, BridgeError, bridge_tls_context
from .const import CONF_CA_CERTIFICATE, CONF_DISPLAY_ID, CONF_ENDPOINT, CONF_TOKEN, DOMAIN

_LOGGER = logging.getLogger(__name__)


class FlightWallCoordinator(DataUpdateCoordinator[dict]):
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, tls_context=None):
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

    async def _async_update_data(self):
        try:
            status = await self.client.status(self.display_id)
            tls = status.get("tls") or {}
            roots = tls.get("trusted_ca_sha256")
            verified_leaf = None
            if (tls.get("reload_ok") is True and type(roots) is list and len(roots) == 2
                    and roots == self.trusted_ca_sha256 and tls.get("leaf_sha256")):
                peer = await self.client.verified_peer_leaf_sha256()
                if peer == tls["leaf_sha256"]:
                    verified_leaf = peer
            return {**status, "ha_verified_bridge_leaf_sha256": verified_leaf}
        except BridgeAuthError as err:
            raise ConfigEntryAuthFailed("FlightWall bridge rejected credentials") from err
        except BridgeError as err:
            raise UpdateFailed(str(err)) from err


async def async_create_coordinator(hass: HomeAssistant, entry: ConfigEntry) -> FlightWallCoordinator:
    try:
        context = await hass.async_add_executor_job(
            bridge_tls_context, entry.data[CONF_ENDPOINT], entry.data.get(CONF_CA_CERTIFICATE, "")
        )
        return FlightWallCoordinator(hass, entry, context)
    except ValueError:
        raise ConfigEntryError("Invalid bridge connection configuration") from None


type FlightWallConfigEntry = ConfigEntry[FlightWallCoordinator]
