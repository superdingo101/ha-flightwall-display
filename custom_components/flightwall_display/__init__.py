"""Experimental FlightWall Display integration scaffold.

The runtime integration is deliberately not implemented yet.
"""

import logging

from homeassistant.core import HomeAssistant
from homeassistant.helpers.typing import ConfigType

_LOGGER = logging.getLogger(__name__)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Reject configuration until the integration is implemented."""
    _LOGGER.error("FlightWall Display is an experimental scaffold, not installable yet")
    return False
