"""Device contact status, not a physical rendering acknowledgment."""
from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import FlightWallConfigEntry, FlightWallCoordinator


async def async_setup_entry(
    hass: HomeAssistant, entry: FlightWallConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
):
    async_add_entities([FlightWallContact(entry.runtime_data)])


class FlightWallContact(CoordinatorEntity[FlightWallCoordinator], BinarySensorEntity):
    _attr_has_entity_name = True
    _attr_translation_key = "device_contact"
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator):
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.display_id}_contact"
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, coordinator.display_id)})

    @property
    def is_on(self):
        return self.coordinator.data["device_online"]
