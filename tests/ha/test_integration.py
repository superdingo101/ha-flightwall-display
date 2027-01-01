"""Home Assistant config flow, actions and real loopback bridge integration."""
from __future__ import annotations

from uuid import uuid4
from datetime import datetime, timezone
from unittest.mock import patch

import msgpack
import pytest
import pytest_socket
import voluptuous as vol
from aiohttp.test_utils import TestClient, TestServer
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import device_registry as dr, entity_registry as er
try:
    from pytest_homeassistant.common import MockConfigEntry
except ModuleNotFoundError as exc:
    if exc.name != "pytest_homeassistant":
        raise
    from pytest_homeassistant_custom_component.common import MockConfigEntry

from flightwall_bridge.server import Enrollment, make_apps
from flightwall_bridge.state import DisplayState
from custom_components.flightwall_display.const import DOMAIN, CONF_DISPLAY_ID, CONF_LABEL, CONF_ENDPOINT, CONF_TOKEN


@pytest.fixture
async def local_bridge():
    # Real local HTTP only: allow loopback connections, keep all other hosts blocked.
    pytest_socket.enable_socket()
    pytest_socket.socket_allow_hosts(["127.0.0.1"], allow_unix_socket=True)
    now = [100.0]
    state = DisplayState(clock=lambda: now[0])
    enrollment = Enrollment(str(uuid4()), "Lab display", "127.0.0.1", "x"*43)
    control, data = make_apps(enrollment, state)
    async with TestClient(TestServer(control)) as ctrl, TestClient(TestServer(data)) as device:
        yield state, now, enrollment, str(ctrl.make_url("/")).rstrip("/"), device


def config(bridge):
    _, _, enrollment, endpoint, _ = bridge
    return {CONF_ENDPOINT: endpoint, CONF_TOKEN: enrollment.token}


async def setup_entry(hass, bridge):
    _, _, enrollment, _, _ = bridge
    entry = MockConfigEntry(
        domain=DOMAIN, unique_id=enrollment.display_id, title=enrollment.label,
        data={**config(bridge), CONF_DISPLAY_ID: enrollment.display_id, CONF_LABEL: enrollment.label},
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    return entry


def get_device(hass, entry):
    devices = dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
    assert len(devices) == 1
    device = devices[0]
    assert (DOMAIN, entry.unique_id) in device.identifiers
    return device


async def poll(device):
    async with device.post("/v2/flights", data=b"SIMULATED") as response:
        assert response.status == 200
        return msgpack.unpackb(await response.read(), raw=False)


async def test_real_config_flow_and_duplicate(hass, local_bridge):
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], config(local_bridge))
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    entry = result["result"]
    assert entry.state is ConfigEntryState.LOADED
    assert entry.unique_id == local_bridge[2].display_id
    device = get_device(hass, entry)
    assert device is not None

    duplicate = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    duplicate = await hass.config_entries.flow.async_configure(duplicate["flow_id"], config(local_bridge))
    assert duplicate["type"] is FlowResultType.ABORT
    assert duplicate["reason"] == "already_configured"


async def test_invalid_auth_and_url(hass, local_bridge):
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {**config(local_bridge), CONF_ENDPOINT: "http://192.168.1.2:8080"})
    assert result["errors"] == {"base": "invalid_connection"}
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {**config(local_bridge), CONF_TOKEN: "q"*43})
    assert result["errors"] == {"base": "invalid_auth"}
    assert not hass.config_entries.async_entries(DOMAIN)


async def test_actions_entities_and_expiry(hass, local_bridge):
    state, now, enrollment, _, device_client = local_bridge
    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    registry = er.async_get(hass)
    contact = registry.async_get_entity_id("binary_sensor", DOMAIN, f"{enrollment.display_id}_contact")
    desired = registry.async_get_entity_id("sensor", DOMAIN, f"{enrollment.display_id}_desired_state")
    assert contact and desired
    assert hass.states.get(contact).state == "off"
    assert hass.states.get(desired).state == "idle"
    await hass.services.async_call(DOMAIN, "show_message", {
        "device_id": device.id, "line1": "ABCDEFGHIJKLMNOPQRST", "line2": "01234567890123456789", "duration": 10,
    }, blocking=True)
    assert state.status()["desired_state"] == "message"
    assert state.status()["last_served_revision"] is None
    assert hass.states.get(desired).attributes["delivery_pending"] is True
    record = (await poll(device_client))["f"][0]
    assert record["orig"] == "ABCDEFGHIJKLMNOPQRST"
    assert record["ac_name"] == "01234567890123456789"
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get(contact).state == "on"
    observed = hass.states.get(desired)
    assert observed.state == "message"
    assert observed.attributes["delivery_pending"] is False
    assert observed.attributes["revision"] == observed.attributes["last_served_revision"]
    assert "ABCDEFGHIJKLMNOPQRST" not in str(observed)

    now[0] += 10
    assert await poll(device_client) == {"v": 1, "f": []}
    await entry.runtime_data.async_refresh()
    assert hass.states.get(desired).state == "idle"
    await hass.services.async_call(DOMAIN, "show_message", {
        "device_id": device.id, "line1": "GARAGE CLOSED"
    }, blocking=True)
    assert (await poll(device_client))["f"][0]["ac_name"] == " "
    await hass.services.async_call(DOMAIN, "clear_message", {"device_id": device.id}, blocking=True)
    assert await poll(device_client) == {"v": 1, "f": []}
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.NOT_LOADED
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call(DOMAIN, "clear_message", {"device_id": device.id}, blocking=True)


async def test_invalid_action_and_unknown_target(hass, local_bridge):
    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call(DOMAIN, "show_message", {
            "device_id": device.id, "line1": "bad private text!"
        }, blocking=True)
    with pytest.raises(ServiceValidationError):
        await hass.services.async_call(DOMAIN, "clear_message", {"device_id": "unknown"}, blocking=True)
    assert local_bridge[0].revision == 0


async def test_custom_heading_action_and_validation(hass, local_bridge):
    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    await hass.services.async_call(DOMAIN, "show_message", {
        "device_id": device.id, "line1": "Garage open", "headline": "home status",
    }, blocking=True)
    record = (await poll(local_bridge[4]))["f"][0]
    assert record["al_name"] == record["al_short"] == "HOME STATUS"
    assert record["orig"] == "GARAGE OPEN"
    revision = local_bridge[0].revision
    for invalid in ("bad!", " ", "é"):
        with pytest.raises(ServiceValidationError):
            await hass.services.async_call(DOMAIN, "show_message", {
                "device_id": device.id, "line1": "VALID", "headline": invalid,
            }, blocking=True)
        assert local_bridge[0].revision == revision


async def test_late_device_poll_delivers_expired_duration_once(hass, local_bridge):
    """HA diagnostics must report pending until a late device poll completes."""
    state, now, enrollment, _, device_client = local_bridge
    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    await hass.services.async_call(DOMAIN, "show_message", {
        "device_id": device.id, "line1": "LATE POLL", "duration": 10,
    }, blocking=True)
    original_revision = state.revision
    now[0] += 11
    await entry.runtime_data.async_refresh()
    sensor = er.async_get(hass).async_get_entity_id(
        "sensor", DOMAIN, f"{enrollment.display_id}_desired_state")
    assert hass.states.get(sensor).state == "message"
    assert hass.states.get(sensor).attributes["delivery_pending"] is True
    assert state.status()["remaining_seconds"] == 0
    assert (await poll(device_client))["f"][0]["orig"] == "LATE POLL"
    assert state.status()["last_served_revision"] == original_revision
    assert await poll(device_client) == {"v": 1, "f": []}
    await entry.runtime_data.async_refresh()
    assert hass.states.get(sensor).state == "idle"


async def test_unavailable_bridge_and_recovery(hass, local_bridge):
    from custom_components.flightwall_display.client import BridgeUnavailable

    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    coordinator = entry.runtime_data
    contact = er.async_get(hass).async_get_entity_id("binary_sensor", DOMAIN, f"{entry.unique_id}_contact")
    with patch.object(coordinator.client, "status", side_effect=BridgeUnavailable("Bridge unreachable")):
        await coordinator.async_refresh()
        assert hass.states.get(contact).state == "unavailable"
        with pytest.raises(HomeAssistantError, match="Bridge unreachable"):
            await hass.services.async_call(DOMAIN, "clear_message", {"device_id": device.id}, blocking=True)
    await coordinator.async_refresh()
    assert hass.states.get(contact).state == "off"


@pytest.mark.parametrize("expires_while_unloaded", [False, True])
async def test_reload_reads_live_message_without_reset_or_replay(hass, local_bridge, expires_while_unloaded):
    """Reload against the same independent bridge; never reset its TTL."""
    state, now, _, _, device_client = local_bridge
    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    registry = er.async_get(hass)
    desired = registry.async_get_entity_id("sensor", DOMAIN, f"{entry.unique_id}_desired_state")
    contact = registry.async_get_entity_id("binary_sensor", DOMAIN, f"{entry.unique_id}_contact")
    await hass.services.async_call(DOMAIN, "show_message", {
        "device_id": device.id, "line1": "Reload test", "duration": 60,
    }, blocking=True)
    payload = await poll(device_client)
    assert payload["f"][0]["orig"] == "RELOAD TEST"
    initial = state.status()
    assert initial["revision"] == initial["last_served_revision"] == 1
    assert initial["remaining_seconds"] == 60
    epoch = initial["epoch"]
    old_coordinator = entry.runtime_data
    now[0] += 15
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.NOT_LOADED
    assert state.status()["remaining_seconds"] == 45
    assert state.status()["revision"] == 1
    now[0] += 45 if expires_while_unloaded else 10
    assert await poll(device_client) == ({"v": 1, "f": []} if expires_while_unloaded else payload)
    before_reload = state.status()
    assert before_reload["epoch"] == epoch
    assert before_reload["revision"] == (2 if expires_while_unloaded else 1)

    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data is not old_coordinator
    assert get_device(hass, entry).id == device.id
    # The fresh coordinator must read the bridge, not replay a stale message.
    assert state.status() == before_reload
    observed = hass.states.get(desired)
    assert observed.state == ("idle" if expires_while_unloaded else "message")
    assert observed.attributes["revision"] == before_reload["revision"]
    assert observed.attributes["last_served_revision"] == before_reload["last_served_revision"]
    assert observed.attributes["remaining_seconds"] == (0 if expires_while_unloaded else 35)
    assert hass.states.get(contact).state == "on"

    if not expires_while_unloaded:
        now[0] += 34
        assert await poll(device_client) == payload
        now[0] += 1
        assert await poll(device_client) == {"v": 1, "f": []}
        await entry.runtime_data.async_refresh()
        assert hass.states.get(desired).state == "idle"
        assert state.status()["revision"] == 2
    # Actions still work on the same enrolled device after reloading.
    await hass.services.async_call(DOMAIN, "show_message", {
        "device_id": device.id, "line1": "After reload", "duration": 20,
    }, blocking=True)
    assert (await poll(device_client))["f"][0]["orig"] == "AFTER RELOAD"
    assert state.status()["revision"] == 3
    await hass.services.async_call(DOMAIN, "clear_message", {"device_id": device.id}, blocking=True)
    assert state.status()["revision"] == 4
    assert state.status()["epoch"] == epoch
    assert await poll(device_client) == {"v": 1, "f": []}


async def test_reconfigure_same_identity(hass, local_bridge):
    entry = await setup_entry(hass, local_bridge)
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "reconfigure", "entry_id": entry.entry_id})
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.flow.async_configure(result["flow_id"], config(local_bridge))
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED


async def test_admin_action_and_ha_template(hass, local_bridge, hass_read_only_user):
    from homeassistant.core import Context
    from homeassistant.exceptions import Unauthorized
    from homeassistant.helpers.script import Script
    from homeassistant.helpers.config_validation import SCRIPT_SCHEMA

    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    with pytest.raises(Unauthorized):
        await hass.services.async_call(
            DOMAIN, "show_message", {"device_id": device.id, "line1": "PRIVATE"},
            blocking=True, context=Context(user_id=hass_read_only_user.id),
        )
    assert local_bridge[0].revision == 0
    hass.states.async_set("sensor.lab_garage", "closed")
    script = Script(hass, SCRIPT_SCHEMA([{
        "action": "flightwall_display.show_message",
        "data": {"device_id": device.id, "line1": "{{ 'Garage ' + states('sensor.lab_garage') }}",
                 "headline": "{{ 'Status ' + states('sensor.lab_garage') }}", "duration": 60},
    }]), "Test template", DOMAIN)
    await script.async_run(context=Context())
    record = (await poll(local_bridge[4]))["f"][0]
    assert (record["orig"], record["al_name"]) == ("GARAGE CLOSED", "STATUS CLOSED")
    hass.states.async_set("sensor.lab_garage", "open")
    await script.async_run(context=Context())
    record = (await poll(local_bridge[4]))["f"][0]
    assert (record["orig"], record["al_name"]) == ("GARAGE OPEN", "STATUS OPEN")

@pytest.mark.parametrize(("line1", "line2", "expected1", "expected2"), [
    ("Garage closed", "Dinner at 6pm", "GARAGE CLOSED", "DINNER AT 6PM"),
    ("abcdefghijklmnopqrst", "aBcDeFgHiJ0123456789", "ABCDEFGHIJKLMNOPQRST", "ABCDEFGHIJ0123456789"),
    ("Fan off", "", "FAN OFF", " "),
    ("Garage Closed", None, "GARAGE CLOSED", " "),
    ("  72f ", "ev 85", "  72F ", "EV 85"),
])
async def test_action_automatically_normalizes_case(hass, local_bridge, line1, line2, expected1, expected2):
    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    data = {"device_id": device.id, "line1": line1, "duration": 60}
    if line2 is not None:
        data["line2"] = line2
    await hass.services.async_call(DOMAIN, "show_message", data, blocking=True)
    record = (await poll(local_bridge[4]))["f"][0]
    assert record["orig"] == expected1
    assert record["ac_name"] == expected2
    assert local_bridge[0].revision == 1


@pytest.mark.parametrize(("line1", "line2"), [
    ("ß", ""), ("ı", ""), ("ſ", ""), ("café", ""), ("A!", ""),
    ("   ", ""), ("a"*21, ""), ("", ""), ("ok", "ß"),
    ("ok", "a"*21), ("ok", " "), ("ok", "a\tb"), ("line\nbreak", ""),
])
async def test_action_rejects_unsupported_input_before_mutation(hass, local_bridge, line1, line2):
    entry = await setup_entry(hass, local_bridge)
    device = get_device(hass, entry)
    # HA rejects length violations at schema validation, before calling the
    # service handler; other unsupported characters fail in the client.
    error_type = vol.Invalid if not 1 <= len(line1) <= 20 or len(line2) > 20 else ServiceValidationError
    with pytest.raises(error_type):
        await hass.services.async_call(DOMAIN, "show_message", {
            "device_id": device.id, "line1": line1, "line2": line2,
        }, blocking=True)
    assert local_bridge[0].revision == 0
    assert await poll(local_bridge[4]) == {"v": 1, "f": []}

async def test_tls_diagnostics(hass, local_bridge):
    state, _, enrollment, endpoint, device = local_bridge
    now = int(datetime.now(timezone.utc).timestamp())
    metadata = {"leaf_expires_at": now + 60 * 86400,
                "ca_expires_at": now + 500 * 86400, "reload_ok": True}
    control, _ = make_apps(enrollment, state, tls_status=lambda: dict(metadata))
    async with TestClient(TestServer(control)) as ctrl:
        bridge = state, None, enrollment, str(ctrl.make_url("/")).rstrip("/"), device
        entry = await setup_entry(hass, bridge)
        registry = er.async_get(hass)
        def entity(key):
            return registry.async_get_entity_id("sensor", DOMAIN, f"{enrollment.display_id}_{key}")
        leaf_id, ca_id, health_id = map(entity, ("leaf_expires_at", "ca_expires_at", "tls_health"))
        assert all((leaf_id, ca_id, health_id))
        assert datetime.fromisoformat(hass.states.get(leaf_id).state).timestamp() == metadata["leaf_expires_at"]
        assert datetime.fromisoformat(hass.states.get(ca_id).state).timestamp() == metadata["ca_expires_at"]
        assert hass.states.get(health_id).state == "healthy"
        for changes, expected in (
            ({"leaf_expires_at": now + 10 * 86400}, "renewal_due"),
            ({"ca_expires_at": now + 350 * 86400}, "ca_rotation_due"),
            ({"reload_ok": False}, "reload_failed"),
        ):
            metadata.update(changes)
            await entry.runtime_data.async_refresh()
            await hass.async_block_till_done()
            assert hass.states.get(health_id).state == expected
        assert await hass.config_entries.async_unload(entry.entry_id)
