"""Experimental local-only FlightWall Display integration."""
from __future__ import annotations

import voluptuous as vol

from homeassistant.const import CONF_DEVICE_ID, Platform
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.config_entries import ConfigEntryState
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv, device_registry as dr
from homeassistant.helpers.typing import ConfigType
from homeassistant.helpers.service import async_register_admin_service

from .client import BridgeError
from .const import (
    CONF_DISPLAY_ID, CONF_LABEL, DEFAULT_TTL, DOMAIN, FULL_ROW_WIDTH, HEADLINE_WIDTH, MAX_TTL,
    MIN_TTL, SERVICE_CLEAR, SERVICE_SHOW,
)
from .coordinator import FlightWallConfigEntry, async_create_coordinator

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
PLATFORMS = [Platform.BINARY_SENSOR, Platform.SENSOR]
SHOW_SCHEMA = vol.Schema({
    vol.Required(CONF_DEVICE_ID): cv.string,
    vol.Required("line1"): vol.All(str, vol.Length(min=1, max=FULL_ROW_WIDTH)),
    vol.Optional("line2", default=""): vol.All(str, vol.Length(max=FULL_ROW_WIDTH)),
    vol.Optional("headline"): vol.All(str, vol.Length(min=1, max=HEADLINE_WIDTH)),
    vol.Optional("duration", default=DEFAULT_TTL): vol.All(
        lambda x: x if type(x) is int else _invalid_duration(),
        vol.Range(min=MIN_TTL, max=MAX_TTL),
    ),
})
CLEAR_SCHEMA = vol.Schema({vol.Required(CONF_DEVICE_ID): cv.string})


def _invalid_duration():
    raise vol.Invalid("duration must be an integer")


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    async def handle(call: ServiceCall) -> None:
        registry = dr.async_get(hass)
        device = registry.async_get(call.data[CONF_DEVICE_ID])
        if device is None:
            raise ServiceValidationError("Select an enrolled FlightWall display")
        # HA 2026.12 uses a single config entry per device; older versions expose a set.
        entry_ids = (device.config_entry_id,) if hasattr(device, "config_entry_id") else device.config_entries
        entries = [
            entry for entry_id in entry_ids
            if (entry := hass.config_entries.async_get_entry(entry_id)) is not None
            and entry.domain == DOMAIN and entry.state == ConfigEntryState.LOADED
            and (DOMAIN, entry.data[CONF_DISPLAY_ID]) in device.identifiers
        ]
        if len(entries) != 1:
            raise ServiceValidationError("FlightWall display is not available")
        coordinator = entries[0].runtime_data
        try:
            if call.service == SERVICE_SHOW:
                await coordinator.client.show(
                    coordinator.display_id, call.data["line1"], call.data["line2"],
                    call.data["duration"],
                    **({"headline": call.data["headline"]} if "headline" in call.data else {}),
                )
            else:
                await coordinator.client.clear(coordinator.display_id)
        except ValueError as err:
            raise ServiceValidationError(str(err)) from None
        except BridgeError as err:
            raise HomeAssistantError(str(err)) from None
        # Request a refresh without calling the device again or asserting rendering.
        await coordinator.async_request_refresh()

    async_register_admin_service(hass, DOMAIN, SERVICE_SHOW, handle, schema=SHOW_SCHEMA)
    async_register_admin_service(hass, DOMAIN, SERVICE_CLEAR, handle, schema=CLEAR_SCHEMA)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: FlightWallConfigEntry) -> bool:
    coordinator = await async_create_coordinator(hass, entry)
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, entry.data[CONF_DISPLAY_ID])},
        name=entry.data[CONF_LABEL],
        manufacturer="TheFlightWall",
        model="FlightWall Mini",
    )
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: FlightWallConfigEntry) -> bool:
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
