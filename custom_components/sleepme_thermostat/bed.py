"""A two-sided bed: who is active on each side in the Chilipad app.

One entry covers the whole bed, because one login can read and change both
sides. Pads have their own entries: they stay put when people swap sides.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .app_api import AppAuthError, AppError, Bed, SleepMeAppClient
from .const import BED_SCAN_INTERVAL, CONF_APP_LOGIN, CONF_BED_ID, DOMAIN

_LOGGER = logging.getLogger(__name__)

PLATFORMS = ["select"]


def token_store(hass: HomeAssistant, entry_id: str) -> Store[dict[str, Any]]:
    """Return where the current sign-in token is kept."""
    return Store(hass, 1, f"{DOMAIN}.{entry_id}.bed", private=True)


class BedCoordinator(DataUpdateCoordinator[Bed]):
    """Keeps a bed in step with SleepMe."""

    config_entry: ConfigEntry

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        """Set up the coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=entry.title,
            update_interval=timedelta(seconds=BED_SCAN_INTERVAL),
        )
        login = entry.data[CONF_APP_LOGIN]
        self.client = SleepMeAppClient(
            async_get_clientsession(hass),
            login["client_id"],
            login["refresh_token"],
            login[CONF_EMAIL],
            login.get(CONF_PASSWORD),
            login.get("device_key"),
        )
        self._bed_id: str = entry.data[CONF_BED_ID]
        self._login_token: str = login["refresh_token"]
        self._lock = asyncio.Lock()
        self._store = token_store(hass, entry.entry_id)
        # A sign-in token newer than the one in the config entry, its device key,
        # and the config entry's token it replaced.
        self._newer: dict[str, Any] | None = None

    async def async_load(self) -> None:
        """Load the token saved before a restart, unless there was a new sign-in."""
        newer = await self._store.async_load()
        if newer and newer["replaces"] == self._login_token:
            self._newer = newer
            self.client.refresh_token = newer["value"]
            self.client.device_key = newer["device"]

    # Reading and changing

    async def _async_update_data(self) -> Bed:
        try:
            async with self._lock:
                return await self.client.bed(self._bed_id)
        except AppAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except AppError as err:
            raise UpdateFailed(str(err)) from err
        finally:
            await self._save_token()

    async def _claim(self, bed: Bed, active: dict[str, str | None]) -> Bed:
        """Set who is active on both sides, then read it back to be sure."""
        if active == bed.active:
            return bed
        await self.client.set_active(bed.id, active)
        after = await self.client.bed(self._bed_id)
        if after.active != active:
            raise AppError("SleepMe accepted the change but did not apply it")
        return after

    async def async_set_person(self, side: str, person: str | None) -> None:
        """Choose who is active on a side. Someone on the other side moves over."""
        try:
            async with self._lock:
                bed = await self.client.bed(self._bed_id)
                active = {
                    s: None if person and who == person else who
                    for s, who in bed.active.items()
                }
                active[side] = person
                bed = await self._claim(bed, active)
        except AppAuthError as err:
            self.config_entry.async_start_reauth(self.hass)
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="app_sign_in_expired"
            ) from err
        except AppError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="side_not_changed",
                translation_placeholders={"error": str(err)},
            ) from err
        finally:
            await self._save_token()
        self.async_set_updated_data(bed)

    async def _save_token(self) -> None:
        """Keep a renewed token. The config entry is left alone: changing it reloads."""
        value, device = self.client.refresh_token, self.client.device_key
        login = self.config_entry.data[CONF_APP_LOGIN]
        saved = self._newer or {
            "value": self._login_token,
            "device": login.get("device_key"),
        }
        if value and (value, device) != (saved["value"], saved["device"]):
            self._newer = {
                "replaces": self._login_token,
                "value": value,
                "device": device,
            }
            await self._store.async_save(self._newer)


async def async_setup_bed(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up a bed entry."""
    coordinator = BedCoordinator(hass, entry)
    await coordinator.async_load()
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_forget_pad_login(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Remove the per-pad app login and switch that the bed entry replaced."""
    await Store(hass, 1, f"{DOMAIN}.{entry.entry_id}.active_side").async_remove()
    registry = er.async_get(hass)
    unique_id = f"{DOMAIN}_{entry.data.get('device_id')}_active_side"
    if entity_id := registry.async_get_entity_id("switch", DOMAIN, unique_id):
        registry.async_remove(entity_id)
    hass.config_entries.async_update_entry(
        entry,
        data={k: v for k, v in entry.data.items() if k != CONF_APP_LOGIN},
        minor_version=2,
    )
