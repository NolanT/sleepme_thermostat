"""A two-sided bed: who is active on each side in the Chilipad app, and vacation.

One entry covers the whole bed, because one login can read and change both
sides. Pads have their own entries: they stay put when people swap sides.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from typing import Any

from homeassistant.components import persistent_notification
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD, STATE_OFF, STATE_ON
from homeassistant.core import (
    CALLBACK_TYPE,
    Event,
    EventStateChangedData,
    HomeAssistant,
    callback,
)
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.event import async_track_state_change_event
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .app_api import AppAuthError, AppError, Bed, SleepMeAppClient
from .const import (
    BED_NOTIFY_AFTER_FAILURES,
    BED_SCAN_INTERVAL,
    CONF_APP_LOGIN,
    CONF_BED_ID,
    CONF_VACATION_ENTITY,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS = ["select"]


def memory_store(hass: HomeAssistant, entry_id: str) -> Store[dict[str, Any]]:
    """Return where vacation memory and the current sign-in token are kept."""
    return Store(hass, 1, f"{DOMAIN}.{entry_id}.bed", private=True)


class BedCoordinator(DataUpdateCoordinator[Bed]):
    """Keeps a bed in step with SleepMe and with vacation mode."""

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
        self._store = memory_store(hass, entry.entry_id)
        # vacation: whether the current vacation was already handled
        # resume:   side to the user ID that was active there when it began
        # pending:  "pause" or "resume" still to be confirmed by SleepMe
        # token:    a sign-in token newer than the one in the config entry, its
        #           device key, and the config entry's token it replaced
        self._memory: dict[str, Any] = {
            "vacation": False,
            "resume": {},
            "pending": None,
            "token": None,
        }
        self._failures = 0

    async def async_load(self) -> None:
        """Load what was remembered before a restart."""
        self._memory.update(await self._store.async_load() or {})
        newer = self._memory["token"]
        if newer and newer["replaces"] == self._login_token:
            self.client.refresh_token = newer["value"]
            self.client.device_key = newer["device"]

    async def _remember(self, **changes: Any) -> None:
        self._memory.update(changes)
        await self._store.async_save(self._memory)

    # Reading and changing

    async def _async_update_data(self) -> Bed:
        try:
            async with self._lock:
                bed = await self.client.bed(self._bed_id)
                if self._memory["pending"]:
                    bed = await self._apply_pending(bed)
        except AppAuthError as err:
            self._count_failure()
            raise ConfigEntryAuthFailed(str(err)) from err
        except AppError as err:
            self._count_failure()
            raise UpdateFailed(str(err)) from err
        finally:
            await self._save_token()
        return bed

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
        """Choose who is active on a side. Someone on the other side moves over.

        This replaces any vacation change still waiting.
        """
        try:
            async with self._lock:
                if self._memory["pending"]:
                    await self._remember(pending=None)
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
        self._clear_failures()
        self.async_set_updated_data(bed)

    async def _save_token(self) -> None:
        """Keep a renewed token. The config entry is left alone: changing it reloads."""
        value, device = self.client.refresh_token, self.client.device_key
        login = self.config_entry.data[CONF_APP_LOGIN]
        saved = self._memory["token"] or {
            "value": self._login_token,
            "device": login.get("device_key"),
        }
        if value and (value, device) != (saved["value"], saved["device"]):
            await self._remember(
                token={
                    "replaces": self._login_token,
                    "value": value,
                    "device": device,
                }
            )

    # Vacation

    @callback
    def async_watch_vacation(self) -> CALLBACK_TYPE:
        """Follow the vacation entity, including changes missed while HA was down."""
        entity_id = self.config_entry.options.get(CONF_VACATION_ENTITY)
        if not entity_id:
            return lambda: None

        async def changed(event: Event[EventStateChangedData]) -> None:
            if new := event.data["new_state"]:
                await self._vacation(new.state)

        async def started(hass: HomeAssistant) -> None:
            if state := hass.states.get(entity_id):
                await self._vacation(state.state)

        stop_watching = async_track_state_change_event(self.hass, entity_id, changed)
        stop_start = async_at_started(self.hass, started)

        @callback
        def stop() -> None:
            stop_watching()
            stop_start()

        return stop

    async def _vacation(self, state: str) -> None:
        async with self._lock:
            if state == STATE_ON and not self._memory["vacation"]:
                # People still waiting to be put back should count as active.
                waiting = self._memory["pending"] == "resume"
                resume = self._memory["resume"] if waiting else {}
                await self._remember(vacation=True, resume=resume, pending="pause")
            elif state == STATE_OFF and self._memory["vacation"]:
                pending = "resume" if self._memory["resume"] else None
                await self._remember(vacation=False, pending=pending)
            else:
                return
        self._clear_failures()
        if self._memory["pending"]:
            await self.async_refresh()

    async def _apply_pending(self, bed: Bed) -> Bed:
        """Make the waiting vacation change. Called with the lock held."""
        resume: dict[str, str] = self._memory["resume"]
        if self._memory["pending"] == "pause":
            now = {side: who for side, who in bed.active.items() if who}
            if now:
                waiting = {s: w for s, w in resume.items() if w not in now.values()}
                # Saved first, so a lost answer or a restart can't forget it.
                await self._remember(resume={**waiting, **now})
            bed = await self._claim(bed, dict.fromkeys(bed.active))
            await self._remember(pending=None)
        else:
            active = dict(bed.active)
            for side, who in resume.items():
                # Leave any choice made in the meantime alone.
                if not active[side] and who not in active.values():
                    active[side] = who
            bed = await self._claim(bed, active)
            await self._remember(pending=None, resume={})
        self._clear_failures()
        return bed

    @property
    def _notification_id(self) -> str:
        return f"{DOMAIN}_{self.config_entry.entry_id}_bed"

    @callback
    def _count_failure(self) -> None:
        if not (pending := self._memory["pending"]):
            return
        self._failures += 1
        if self._failures == BED_NOTIFY_AFTER_FAILURES:
            goal = (
                "off for vacation" if pending == "pause" else "back on after vacation"
            )
            persistent_notification.async_create(
                self.hass,
                f"Could not switch {self.config_entry.title} {goal}. It will keep "
                "trying. You can also change it in the Chilipad app.",
                "Chilipad bed not switched",
                self._notification_id,
            )

    @callback
    def _clear_failures(self) -> None:
        if self._failures >= BED_NOTIFY_AFTER_FAILURES:
            persistent_notification.async_dismiss(self.hass, self._notification_id)
        self._failures = 0


async def async_setup_bed(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up a bed entry."""
    coordinator = BedCoordinator(hass, entry)
    await coordinator.async_load()
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(coordinator.async_watch_vacation())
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
        options={k: v for k, v in entry.options.items() if k != CONF_VACATION_ENTITY},
        minor_version=2,
    )
