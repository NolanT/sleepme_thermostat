"""The Chilipad app's "active" switch for one side, and vacation handling."""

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
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.event import async_track_state_change_event
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util.hass_dict import HassKey

from .app_api import AppAuthError, AppError, Bed, SleepMeAppClient
from .const import (
    ACTIVE_SIDE_NOTIFY_AFTER_FAILURES,
    ACTIVE_SIDE_SCAN_INTERVAL,
    APP_LOGIN,
    CONF_APP_LOGIN,
    CONF_VACATION_ENTITY,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)

# SleepMe takes both sides in one request, so two people's changes must not overlap.
BED_LOCKS: HassKey[dict[str, asyncio.Lock]] = HassKey(f"{DOMAIN}_locks")


def memory_store(hass: HomeAssistant, entry_id: str) -> Store[dict[str, Any]]:
    """Return where vacation memory and the current sign-in token are kept."""
    return Store(hass, 1, f"{DOMAIN}.{entry_id}.active_side", private=True)


class ActiveSideCoordinator(DataUpdateCoordinator[Bed]):
    """Keeps one side of a bed in step with SleepMe and with vacation mode."""

    config_entry: ConfigEntry

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        """Set up the coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=f"{entry.title} active side",
            update_interval=timedelta(seconds=ACTIVE_SIDE_SCAN_INTERVAL),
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
        self.side: str = login["side"]
        self.user_id: str = login["user_id"]
        self._bed_id: str = login["bed_id"]
        self._login_token: str = login["refresh_token"]
        self._lock = hass.data.setdefault(BED_LOCKS, {}).setdefault(
            self._bed_id, asyncio.Lock()
        )
        self._store = memory_store(hass, entry.entry_id)
        # vacation: whether the current vacation was already handled
        # resume:   this side was active when it began
        # pending:  "pause" or "resume" still to be confirmed by SleepMe
        # token:    a sign-in token newer than the one in the config entry, its
        #           device key, and the config entry's token it replaced
        self._memory: dict[str, Any] = {
            "vacation": False,
            "resume": False,
            "pending": None,
            "token": None,
        }
        self._failures = 0

    @property
    def is_active(self) -> bool | None:
        """Whether this person is active on their side. None until first read."""
        # HA types data as always present; it is None until a refresh succeeds.
        if not self.data:
            return None
        return self.data.active[self.side] == self.user_id

    async def async_load(self) -> None:
        """Load what was remembered before a restart."""
        self._memory.update(await self._store.async_load() or {})
        newer = self._memory["token"]
        if newer and newer["replaces"] == self._login_token:
            self.client.refresh_token = newer["value"]
            self.client.device_key = newer.get("device")

    async def _remember(self, **changes: Any) -> None:
        self._memory.update(changes)
        await self._store.async_save(self._memory)

    # Reading and switching

    async def _async_update_data(self) -> Bed:
        try:
            async with self._lock:
                bed = await self.client.bed(self._bed_id)
                if self._memory["pending"]:
                    bed = await self._apply_pending(bed)
        except AppAuthError as err:
            # Not ConfigEntryAuthFailed: that would ask for a new API token.
            self._count_failure()
            self._ask_to_sign_in()
            raise UpdateFailed(str(err)) from err
        except AppError as err:
            self._count_failure()
            raise UpdateFailed(str(err)) from err
        finally:
            await self._save_token()
        return bed

    async def _switch(self, bed: Bed, active: bool) -> Bed:
        """Change this side, then read it back to be sure."""
        holder = bed.active[self.side]
        if active and holder not in (None, self.user_id):
            raise AppError("someone else is active on this side")
        if active == (holder == self.user_id):
            return bed
        await self.client.set_active(bed, self.side, self.user_id if active else None)
        after = await self.client.bed(self._bed_id)
        if (after.active[self.side] == self.user_id) != active:
            raise AppError("SleepMe accepted the change but did not apply it")
        return after

    async def async_set_active(self, active: bool) -> None:
        """Switch by hand. This replaces any vacation change still waiting."""
        try:
            async with self._lock:
                if self._memory["pending"]:
                    await self._remember(pending=None)
                bed = await self._switch(await self.client.bed(self._bed_id), active)
        except AppAuthError as err:
            self._ask_to_sign_in()
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="app_sign_in_expired"
            ) from err
        except AppError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="active_side_not_changed",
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
        if value and (value, device) != (saved["value"], saved.get("device")):
            await self._remember(
                token={
                    "replaces": self._login_token,
                    "value": value,
                    "device": device,
                }
            )

    @callback
    def _ask_to_sign_in(self) -> None:
        self.config_entry.async_start_reauth(self.hass, data={APP_LOGIN: True})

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
                # A resume still waiting means the side should count as active.
                resume = self._memory["pending"] == "resume"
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
        """Make the waiting vacation change. Called with the bed lock held."""
        pause = self._memory["pending"] == "pause"
        if pause and bed.active[self.side] == self.user_id:
            # Saved first, so a lost answer or a restart can't forget it.
            await self._remember(resume=True)
        bed = await self._switch(bed, not pause)
        if pause:
            await self._remember(pending=None)
        else:
            await self._remember(pending=None, resume=False)
        self._clear_failures()
        return bed

    @property
    def _notification_id(self) -> str:
        return f"{DOMAIN}_{self.config_entry.entry_id}_active_side"

    @callback
    def _count_failure(self) -> None:
        if not (pending := self._memory["pending"]):
            return
        self._failures += 1
        if self._failures == ACTIVE_SIDE_NOTIFY_AFTER_FAILURES:
            goal = (
                "off for vacation" if pending == "pause" else "back on after vacation"
            )
            persistent_notification.async_create(
                self.hass,
                f"Could not switch the bed side for {self.config_entry.title} {goal}. It will keep "
                "trying. You can also change it in the Chilipad app.",
                "Chilipad side not switched",
                self._notification_id,
            )

    @callback
    def _clear_failures(self) -> None:
        if self._failures >= ACTIVE_SIDE_NOTIFY_AFTER_FAILURES:
            persistent_notification.async_dismiss(self.hass, self._notification_id)
        self._failures = 0
