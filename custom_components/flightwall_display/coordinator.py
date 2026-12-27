"""Refresh sanitized status from the local bridge."""
from datetime import timedelta
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .client import BridgeClient, BridgeAuthError, BridgeError
from .const import CONF_DISPLAY_ID, CONF_ENDPOINT, CONF_TOKEN, DOMAIN

_LOGGER = logging.getLogger(__name__)


class FlightWallCoordinator(DataUpdateCoordinator[dict]):
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry):
        super().__init__(
            hass, _LOGGER, config_entry=entry, name=DOMAIN,
            update_interval=timedelta(seconds=10),
        )
        self.client = BridgeClient(
            async_get_clientsession(hass), entry.data[CONF_ENDPOINT], entry.data[CONF_TOKEN]
        )
        self.display_id = entry.data[CONF_DISPLAY_ID]

    async def _async_update_data(self):
        try:
            return await self.client.status(self.display_id)
        except BridgeAuthError as err:
            raise ConfigEntryAuthFailed("FlightWall bridge rejected credentials") from err
        except BridgeError as err:
            raise UpdateFailed(str(err)) from err


type FlightWallConfigEntry = ConfigEntry[FlightWallCoordinator]
