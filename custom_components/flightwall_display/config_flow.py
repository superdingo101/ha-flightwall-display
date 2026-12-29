"""Explicitly configure a separate, already enrolled local bridge."""
from __future__ import annotations

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import TextSelector, TextSelectorConfig, TextSelectorType

from .client import (
    BridgeAuthError, BridgeClient, BridgeError, BridgeIncompatible,
    bridge_tls_context, normalize_endpoint, validate_token,
)
from .const import CONF_CA_CERTIFICATE, CONF_DISPLAY_ID, CONF_ENDPOINT, CONF_LABEL, CONF_TOKEN, DOMAIN


class FlightWallConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """No discovery, vendor account requests or network provisioning."""

    VERSION = 1

    async def async_step_user(self, user_input=None):
        return await self._configure("user", user_input)

    async def async_step_reconfigure(self, user_input=None):
        return await self._configure("reconfigure", user_input)

    async def async_step_reauth(self, entry_data):
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input=None):
        return await self._configure("reauth_confirm", user_input)

    async def _configure(self, step, user_input):
        errors = {}
        entry = None
        if step == "reconfigure":
            entry = self._get_reconfigure_entry()
        elif step == "reauth_confirm":
            entry = self._get_reauth_entry()

        if user_input is not None:
            try:
                endpoint = normalize_endpoint(user_input[CONF_ENDPOINT])
                token = validate_token(user_input[CONF_TOKEN])
                ca_certificate = user_input.get(CONF_CA_CERTIFICATE, "")
                tls_context = await self.hass.async_add_executor_job(bridge_tls_context, endpoint, ca_certificate)
            except ValueError:
                errors["base"] = "invalid_connection"
            else:
                try:
                    client = BridgeClient(async_get_clientsession(self.hass), endpoint, token, tls_context)
                    display = await client.discover()
                    await client.status(display["id"])
                except BridgeAuthError:
                    errors["base"] = "invalid_auth"
                except BridgeIncompatible:
                    errors["base"] = "unsupported_bridge"
                except BridgeError:
                    errors["base"] = "cannot_connect"
                else:
                    await self.async_set_unique_id(display["id"])
                    data = {
                        CONF_ENDPOINT: endpoint,
                        CONF_TOKEN: token,
                        CONF_CA_CERTIFICATE: ca_certificate,
                        CONF_DISPLAY_ID: display["id"],
                        CONF_LABEL: display["label"],
                    }
                    if entry is not None:
                        self._abort_if_unique_id_mismatch()
                        return self.async_update_reload_and_abort(entry, data_updates=data)
                    self._abort_if_unique_id_configured()
                    return self.async_create_entry(title=display["label"], data=data)

        endpoint_marker = vol.Required(CONF_ENDPOINT)
        if entry is not None:
            endpoint_marker = vol.Required(CONF_ENDPOINT, default=entry.data[CONF_ENDPOINT])
        ca_marker = vol.Optional(CONF_CA_CERTIFICATE, default=entry.data.get(CONF_CA_CERTIFICATE, "") if entry else "")
        schema = vol.Schema({
            endpoint_marker: TextSelector(TextSelectorConfig(type=TextSelectorType.URL)),
            vol.Required(CONF_TOKEN): TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
            ca_marker: TextSelector(TextSelectorConfig(multiline=True)),
        })
        return self.async_show_form(step_id=step, data_schema=schema, errors=errors)
