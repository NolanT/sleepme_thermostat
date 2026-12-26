"""Switch for the Chilipad app's "active" setting on this pad's side of the bed."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .active_side import ActiveSideCoordinator
from .const import DOMAIN
from .helpers import build_device_info


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Add the switch when an app login is set up."""
    data = entry.runtime_data
    if data.active_side is None:
        return
    device_id: str = entry.data["device_id"]
    device_info = build_device_info(device_id, entry.title, data.device_info)
    async_add_entities([ActiveSideSwitch(data.active_side, device_id, device_info)])


class ActiveSideSwitch(CoordinatorEntity[ActiveSideCoordinator], SwitchEntity):
    """On when this person is active on their side, so app schedules can run."""

    _attr_has_entity_name = True
    _attr_translation_key = "active_side"
    _attr_icon = "mdi:bed"

    def __init__(
        self,
        coordinator: ActiveSideCoordinator,
        device_id: str,
        device_info: DeviceInfo,
    ) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{DOMAIN}_{device_id}_active_side"
        self._attr_device_info = device_info

    @property
    def is_on(self) -> bool | None:
        """Return whether the side is active."""
        return self.coordinator.is_active

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Make the side active."""
        await self.coordinator.async_set_active(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Make the side inactive."""
        await self.coordinator.async_set_active(False)
