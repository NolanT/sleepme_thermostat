"""Config flow for SleepMe devices."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntry, ConfigFlowResult, OptionsFlow
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD, UnitOfTime
from homeassistant.core import callback
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .active_side import memory_store
from .app_api import AppAuthError, AppError, Bed, SleepMeAppClient, normalize
from .const import (
    API_URL,
    APP_LOGIN,
    CONF_APP_LOGIN,
    CONF_KEEP_PASSWORD,
    CONF_SCAN_INTERVAL,
    CONF_SLEEP_TARGET_HOURS,
    CONF_VACATION_ENTITY,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_SLEEP_TARGET_HOURS,
    DOMAIN,
    MAX_SCAN_INTERVAL,
    MAX_SLEEP_TARGET_HOURS,
    MIN_SCAN_INTERVAL,
    MIN_SLEEP_TARGET_HOURS,
)
from .helpers import is_sleep_tracker
from .sleepme import SleepMeClient
from .sleepme_api import (
    SleepMeAuthError,
    SleepMeConnectionError,
    SleepMeRateLimited,
)
from .validation import vol

_LOGGER = logging.getLogger(__name__)


class SleepMeThermostatConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for SleepMe devices."""

    VERSION = 5

    def __init__(self) -> None:
        self.api_token: str = ""
        self.claimed_devices: list = []
        self._claimed_devices_dict: dict[str, str] = {}
        self._reauth_entry: ConfigEntry | None = None
        self._app_login: dict[str, Any] = {}
        self._app_beds: list[Bed] = []

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Return the options flow handler for this integration."""
        return SleepMeOptionsFlowHandler()

    @staticmethod
    def _schema(api_token: str = "") -> vol.Schema:
        return vol.Schema(
            {
                vol.Required("api_token", default=api_token): str,
            }
        )

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}

        if user_input is not None:
            _LOGGER.debug(
                "User submitted api token (length=%d)",
                len(user_input.get("api_token", "")),
            )
            self.api_token = user_input.get("api_token", "")

            client = SleepMeClient(self.hass, API_URL, self.api_token)

            try:
                self.claimed_devices = await client.get_claimed_devices()
                if not self.claimed_devices:
                    errors["base"] = "no_devices_found"
                else:
                    return await self.async_step_select_device()
            except SleepMeAuthError:
                errors["base"] = "invalid_token"
            except (SleepMeRateLimited, SleepMeConnectionError):
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error fetching claimed devices")
                errors["base"] = "cannot_connect"

        return self.async_show_form(
            step_id="user",
            data_schema=self._schema(self.api_token),
            errors=errors,
        )

    async def async_step_select_device(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2: select a device from the list of claimed devices."""
        errors: dict[str, str] = {}

        if user_input is not None:
            device_id = user_input["device_id"]
            name = self._claimed_devices_dict[device_id]

            await self.async_set_unique_id(device_id)
            self._abort_if_unique_id_configured()

            client = SleepMeClient(self.hass, API_URL, self.api_token, device_id)

            try:
                device_status = await client.get_device_status()
                model = device_status.get("about", {}).get("model")
                product_name = (
                    "Sleep Tracker" if is_sleep_tracker(model) else "Dock Pro"
                )
                return self.async_create_entry(
                    title=f"{product_name} {name}",
                    data={
                        "api_token": self.api_token,
                        "device_id": device_id,
                        "firmware_version": device_status.get("about", {}).get(
                            "firmware_version"
                        ),
                        "mac_address": device_status.get("about", {}).get(
                            "mac_address"
                        ),
                        "model": model,
                        "serial_number": device_status.get("about", {}).get(
                            "serial_number"
                        ),
                    },
                )
            except SleepMeAuthError:
                errors["base"] = "invalid_token"
            except (SleepMeRateLimited, SleepMeConnectionError):
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Error fetching device status")
                errors["base"] = "cannot_fetch_device_info"

        if self.claimed_devices:
            self._claimed_devices_dict = {
                device["id"]: device["name"] for device in self.claimed_devices
            }
        else:
            errors["base"] = "no_devices_found"

        return self.async_show_form(
            step_id="select_device",
            data_schema=vol.Schema(
                {vol.Required("device_id"): vol.In(self._claimed_devices_dict)}
            ),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        """Reauth triggered by coordinator raising ConfigEntryAuthFailed."""
        self._reauth_entry = self.hass.config_entries.async_get_entry(
            self.context["entry_id"]
        )
        if entry_data.get(APP_LOGIN):
            return await self.async_step_app_reauth()
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Prompt for a new API token and validate it against the API."""
        errors: dict[str, str] = {}
        assert self._reauth_entry is not None

        if user_input is not None:
            new_token = user_input["api_token"]
            client = SleepMeClient(self.hass, API_URL, new_token)
            try:
                claimed = await client.get_claimed_devices()
                existing_device_id = self._reauth_entry.data["device_id"]
                if not any(d.get("id") == existing_device_id for d in claimed):
                    errors["base"] = "device_not_found_for_token"
                else:
                    return self.async_update_reload_and_abort(
                        self._reauth_entry,
                        data={**self._reauth_entry.data, "api_token": new_token},
                        reason="reauth_successful",
                    )
            except SleepMeAuthError:
                errors["base"] = "invalid_token"
            except (SleepMeRateLimited, SleepMeConnectionError):
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error during reauth")
                errors["base"] = "cannot_connect"

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required("api_token"): str}),
            errors=errors,
        )

    # The Chilipad app login, for the active-side switch

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Add, replace or remove the app login."""
        entry = self._get_reconfigure_entry()
        if is_sleep_tracker(entry.data.get("model")):
            return self.async_abort(reason="active_side_dock_only")
        if CONF_APP_LOGIN in entry.data:
            return self.async_show_menu(
                step_id="reconfigure", menu_options=["app_login", "app_remove"]
            )
        return await self.async_step_app_login()

    async def async_step_app_remove(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Forget the app login."""
        entry = self._get_reconfigure_entry()
        data = {k: v for k, v in entry.data.items() if k != CONF_APP_LOGIN}
        options = {k: v for k, v in entry.options.items() if k != CONF_VACATION_ENTITY}
        await memory_store(self.hass, entry.entry_id).async_remove()
        return self._save_app_change(entry, data, options, "app_login_removed")

    def _save_app_change(
        self, entry: ConfigEntry, data: dict[str, Any], options: Any, reason: str
    ) -> ConfigFlowResult:
        """Save, reloading once: a loaded entry's update listener already reloads."""
        changed = self.hass.config_entries.async_update_entry(
            entry, data=data, options=options
        )
        if not changed or not entry.update_listeners:
            self.hass.config_entries.async_schedule_reload(entry.entry_id)
        return self.async_abort(reason=reason)

    async def _app_sign_in(
        self, email: str, user_input: dict[str, Any], errors: dict[str, str]
    ) -> SleepMeAppClient | None:
        """Sign in and fill self._app_login, or set an error."""
        password = user_input[CONF_PASSWORD]
        client = SleepMeAppClient(
            async_get_clientsession(self.hass), email=email, password=password
        )
        try:
            user_id = await client.sign_in()
        except AppAuthError:
            errors["base"] = "invalid_app_login"
            return None
        except AppError as err:
            _LOGGER.warning("Chilipad app sign-in failed: %s", err)
            errors["base"] = "cannot_connect"
            return None
        self._app_login = {
            CONF_EMAIL: email,
            "user_id": user_id,
            "client_id": client.client_id,
            "refresh_token": client.refresh_token,
            "device_key": client.device_key,
        }
        if user_input[CONF_KEEP_PASSWORD]:
            self._app_login[CONF_PASSWORD] = password
        return client

    @staticmethod
    def _app_password_fields(keep: bool) -> dict[Any, Any]:
        return {
            vol.Required(CONF_PASSWORD): selector.TextSelector(
                selector.TextSelectorConfig(
                    type=selector.TextSelectorType.PASSWORD,
                    autocomplete="current-password",
                )
            ),
            vol.Required(CONF_KEEP_PASSWORD, default=keep): bool,
        }

    async def async_step_app_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the app login of the person who sleeps on this pad."""
        errors: dict[str, str] = {}
        entry = self._get_reconfigure_entry()
        email = entry.data.get(CONF_APP_LOGIN, {}).get(CONF_EMAIL, "")
        if user_input is not None:
            email = user_input[CONF_EMAIL].strip()
            if client := await self._app_sign_in(email, user_input, errors):
                try:
                    self._app_beds = await client.beds()
                except AppError as err:
                    _LOGGER.warning("Could not read beds from the app API: %s", err)
                    errors["base"] = "cannot_connect"
                else:
                    if not self._app_beds:
                        return self.async_abort(reason="no_bed_sides")
                    return await self.async_step_app_side()
        return self.async_show_form(
            step_id="app_login",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_EMAIL, default=email): str,
                    **self._app_password_fields(keep=False),
                }
            ),
            description_placeholders={"name": entry.title},
            errors=errors,
        )

    async def async_step_app_side(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Find this pad's side of the bed, asking only if it can't be matched."""
        entry = self._get_reconfigure_entry()
        sides = {
            f"{bed.id}|{side}": (bed, side) for bed in self._app_beds for side in "AB"
        }
        choice: str | None = None
        if user_input is not None:
            choice = user_input["side"]
        else:
            mine = {
                normalize(entry.data[key])
                for key in ("device_id", "serial_number", "mac_address")
                if entry.data.get(key)
            }
            found = [k for k, (bed, side) in sides.items() if mine & bed.devices[side]]
            if len(found) == 1:
                choice = found[0]
        if choice is not None:
            bed, side = sides[choice]
            login = {**self._app_login, "bed_id": bed.id, "side": side}
            await memory_store(self.hass, entry.entry_id).async_remove()
            data = {**entry.data, CONF_APP_LOGIN: login}
            return self._save_app_change(entry, data, entry.options, "app_login_saved")
        labels = {
            key: f"{bed.name}, {side}"
            + (f" ({bed.pads[side]})" if bed.pads[side] else "")
            for key, (bed, side) in sides.items()
        }
        return self.async_show_form(
            step_id="app_side",
            data_schema=vol.Schema({vol.Required("side"): vol.In(labels)}),
            description_placeholders={"name": entry.title},
        )

    async def async_step_app_reauth(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the app password again."""
        errors: dict[str, str] = {}
        assert self._reauth_entry is not None
        entry = self._reauth_entry
        old = entry.data[CONF_APP_LOGIN]
        if user_input is not None and await self._app_sign_in(
            old[CONF_EMAIL], user_input, errors
        ):
            if self._app_login["user_id"] != old["user_id"]:
                return self.async_abort(reason="wrong_app_account")
            login = {**self._app_login, "bed_id": old["bed_id"], "side": old["side"]}
            data = {**entry.data, CONF_APP_LOGIN: login}
            return self._save_app_change(
                entry, data, entry.options, "reauth_successful"
            )
        return self.async_show_form(
            step_id="app_reauth",
            data_schema=vol.Schema(self._app_password_fields(CONF_PASSWORD in old)),
            description_placeholders={"name": self._reauth_entry.title},
            errors=errors,
        )


class SleepMeOptionsFlowHandler(OptionsFlow):
    """Options flow for polling and tracker-derived sleep goals.

    `self.config_entry` is set automatically by HA's framework — do not assign
    it in __init__ (the attribute is read-only in HA Core 2024.12+).
    """

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Show + handle the options form."""
        errors: dict[str, str] = {}
        tracker = is_sleep_tracker(self.config_entry.data.get("model"))

        if user_input is not None:
            value = user_input[CONF_SCAN_INTERVAL]
            if not MIN_SCAN_INTERVAL <= value <= MAX_SCAN_INTERVAL:
                errors[CONF_SCAN_INTERVAL] = "invalid_scan_interval"
            elif tracker and not (
                MIN_SLEEP_TARGET_HOURS
                <= user_input[CONF_SLEEP_TARGET_HOURS]
                <= MAX_SLEEP_TARGET_HOURS
            ):
                errors[CONF_SLEEP_TARGET_HOURS] = "invalid_sleep_target"
            else:
                return self.async_create_entry(title="", data=user_input)

        current = self.config_entry.options.get(
            CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
        )
        # NumberSelector intentionally has no min/max bounds — the Python check
        # below is the single source of truth for the allowed range. Bound
        # enforcement at the schema layer would prevent our `invalid_scan_interval`
        # error key from surfacing in the form.
        fields: dict[Any, Any] = {
            vol.Required(CONF_SCAN_INTERVAL, default=current): selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=0,
                    max=86400,
                    step=1,
                    unit_of_measurement=UnitOfTime.SECONDS,
                    mode=selector.NumberSelectorMode.BOX,
                )
            ),
        }
        if tracker:
            current_target = self.config_entry.options.get(
                CONF_SLEEP_TARGET_HOURS, DEFAULT_SLEEP_TARGET_HOURS
            )
            fields[vol.Required(CONF_SLEEP_TARGET_HOURS, default=current_target)] = (
                selector.NumberSelector(
                    selector.NumberSelectorConfig(
                        min=0,
                        max=24,
                        step=0.25,
                        unit_of_measurement=UnitOfTime.HOURS,
                        mode=selector.NumberSelectorMode.BOX,
                    )
                )
            )
        if CONF_APP_LOGIN in self.config_entry.data:
            vacation = self.config_entry.options.get(CONF_VACATION_ENTITY)
            fields[
                vol.Optional(
                    CONF_VACATION_ENTITY, description={"suggested_value": vacation}
                )
            ] = selector.EntitySelector(
                selector.EntitySelectorConfig(
                    domain=["input_boolean", "binary_sensor", "switch"]
                )
            )
        schema = vol.Schema(fields)
        return self.async_show_form(
            step_id="init",
            data_schema=schema,
            errors=errors,
        )
