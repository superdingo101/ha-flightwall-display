"""Expose desired local state and safe delivery diagnostics."""
from homeassistant.components.sensor import SensorEntity, SensorDeviceClass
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
    async_add_entities([FlightWallState(entry.runtime_data)])


class FlightWallState(CoordinatorEntity[FlightWallCoordinator], SensorEntity):
    _attr_has_entity_name = True
    _attr_translation_key = "desired_state"
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = ["idle", "message"]
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator):
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.display_id}_desired_state"
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, coordinator.display_id)})

    @property
    def native_value(self):
        return self.coordinator.data["desired_state"]

    @property
    def extra_state_attributes(self):
        data = self.coordinator.data
        return {
            "revision": data["revision"],
            "last_served_revision": data["last_served_revision"],
            "remaining_seconds": round(data["remaining_seconds"]),
            "contact_age_seconds": (
                None if data["contact_age_seconds"] is None else round(data["contact_age_seconds"])
            ),
        }
