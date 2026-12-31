"""Expose desired local state and safe delivery diagnostics."""
from datetime import datetime, timezone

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
    coordinator = entry.runtime_data
    entities = [FlightWallState(coordinator)]
    if "tls" in coordinator.data:
        entities.extend([FlightWallTLSExpiry(coordinator, "leaf_expires_at"),
                         FlightWallTLSExpiry(coordinator, "ca_expires_at"),
                         FlightWallTLSHealth(coordinator)])
    async_add_entities(entities)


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
            **({"delivery_pending": data["delivery_pending"]} if "delivery_pending" in data else {}),
            "contact_age_seconds": (
                None if data["contact_age_seconds"] is None else round(data["contact_age_seconds"])
            ),
        }

class FlightWallTLSExpiry(CoordinatorEntity[FlightWallCoordinator], SensorEntity):
    _attr_has_entity_name = True
    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator, key):
        super().__init__(coordinator)
        self.key = key
        self._attr_translation_key = key
        self._attr_unique_id = f"{coordinator.display_id}_{key}"
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, coordinator.display_id)})

    @property
    def native_value(self):
        tls = self.coordinator.data.get("tls")
        return datetime.fromtimestamp(tls[self.key], timezone.utc) if tls else None


class FlightWallTLSHealth(CoordinatorEntity[FlightWallCoordinator], SensorEntity):
    _attr_has_entity_name = True
    _attr_translation_key = "tls_health"
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = ["healthy", "renewal_due", "ca_rotation_due", "reload_failed"]
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator):
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.display_id}_tls_health"
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, coordinator.display_id)})

    @property
    def native_value(self):
        tls = self.coordinator.data.get("tls")
        if not tls:
            return None
        now = datetime.now(timezone.utc).timestamp()
        if not tls["reload_ok"]:
            return "reload_failed"
        if tls["ca_expires_at"] - now <= 366 * 86400:
            return "ca_rotation_due"
        if tls["leaf_expires_at"] - now <= 30 * 86400:
            return "renewal_due"
        return "healthy"

    @property
    def extra_state_attributes(self):
        tls = self.coordinator.data.get("tls") or {}
        bridge_roots = tls.get("trusted_ca_sha256")
        ha_roots = self.coordinator.trusted_ca_sha256
        aligned = (bridge_roots == ha_roots
                   if tls.get("reload_ok") is True and bridge_roots and ha_roots else None)
        return {
            "bridge_trusted_ca_sha256": bridge_roots,
            "bridge_active_ca_sha256": tls.get("active_ca_sha256"),
            "bridge_leaf_sha256": tls.get("leaf_sha256"),
            "ha_trusted_ca_sha256": ha_roots,
            "ha_bridge_ca_trust_aligned": aligned,
            "ha_verified_bridge_leaf_sha256": self.coordinator.data.get("ha_verified_bridge_leaf_sha256"),
            "ha_verified_active_ca_sha256": self.coordinator.data.get("ha_verified_active_ca_sha256"),
            "ha_rotation_identity": self.coordinator.data.get("ha_rotation_identity"),
        }
