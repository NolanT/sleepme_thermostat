"""Choice of who is active on each side of a bed in the Chilipad app."""

from __future__ import annotations

from homeassistant.components.select import SelectEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .bed import BedCoordinator
from .const import DOMAIN

NOBODY = "Nobody"


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Add one choice per side."""
    coordinator: BedCoordinator = entry.runtime_data
    async_add_entities(BedSideSelect(coordinator, side) for side in "AB")


class BedSideSelect(CoordinatorEntity[BedCoordinator], SelectEntity):
    """Who is active on one side, so that their app schedules run there."""

    _attr_has_entity_name = True
    _attr_icon = "mdi:bed"

    def __init__(self, coordinator: BedCoordinator, side: str) -> None:
        super().__init__(coordinator)
        bed = coordinator.data
        self._side = side
        self._attr_unique_id = f"{DOMAIN}_bed_{bed.id}_{side}"
        self._attr_translation_key = "side_pad" if bed.pads[side] else "side"
        self._attr_translation_placeholders = {"side": bed.pads[side] or side}
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, f"bed_{bed.id}")},
            name=bed.name,
            manufacturer="SleepMe",
            model="Bed",
        )

    @property
    def options(self) -> list[str]:
        """Return the people on this bed."""
        return [NOBODY, *self.coordinator.data.people.values()]

    @property
    def current_option(self) -> str | None:
        """Return who is active. None if SleepMe doesn't list them on this bed."""
        bed = self.coordinator.data
        who = bed.active[self._side]
        return bed.people.get(who) if who else NOBODY

    async def async_select_option(self, option: str) -> None:
        """Make someone active here, or nobody."""
        people = self.coordinator.data.people
        who = next((key for key, name in people.items() if name == option), None)
        await self.coordinator.async_set_person(self._side, who)
