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

from .app_api import AppAuthError, AppError, Bed, SleepMeAppClient
from .const import (
    API_URL,
    CONF_APP_LOGIN,
    CONF_BED_ID,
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

VACATION_SELECTOR = selector.EntitySelector(
    selector.EntitySelectorConfig(domain=["input_boolean", "binary_sensor", "switch"])
)


class SleepMeThermostatConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for SleepMe devices."""

    VERSION = 5
    MINOR_VERSION = 2

    def __init__(self) -> None:
        self.api_token: str = ""
        self.claimed_devices: list = []
        self._claimed_devices_dict: dict[str, str] = {}
        self._reauth_entry: ConfigEntry | None = None
        self._add_pad = False
        self._app_login: dict[str, Any] = {}
        self._beds: dict[str, Bed] = {}
        self._bed_options: dict[str, Any] = {}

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

        # A bed is only useful next to its pads, so offer it once there is one.
        if user_input is None and not self._add_pad and self._async_current_entries():
            return await self.async_step_add()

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
        if self._reauth_entry and CONF_BED_ID in self._reauth_entry.data:
            return await self.async_step_bed_reauth()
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

    # Beds: the Chilipad app login

    async def async_step_add(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose between a pad or tracker and a bed."""
        return self.async_show_menu(step_id="add", menu_options=["pad", "bed_login"])

    async def async_step_pad(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Continue with the ordinary first step."""
        self._add_pad = True
        return await self.async_step_user()

    async def _app_sign_in(
        self, email: str, user_input: dict[str, Any], errors: dict[str, str]
    ) -> bool:
        """Sign in and read the beds, or set an error."""
        password = user_input[CONF_PASSWORD]
        client = SleepMeAppClient(
            async_get_clientsession(self.hass), email=email, password=password
        )
        try:
            await client.sign_in()
            self._beds = {bed.id: bed for bed in await client.beds()}
        except AppAuthError:
            errors["base"] = "invalid_app_login"
            return False
        except AppError as err:
            _LOGGER.warning("Could not use the Chilipad app login: %s", err)
            errors["base"] = "cannot_connect"
            return False
        self._app_login = {
            CONF_EMAIL: email,
            "client_id": client.client_id,
            "refresh_token": client.refresh_token,
            "device_key": client.device_key,
        }
        if user_input[CONF_KEEP_PASSWORD]:
            self._app_login[CONF_PASSWORD] = password
        return True

    def _save_app_login(self, entry: ConfigEntry, reason: str) -> ConfigFlowResult:
        """Save, reloading once: a loaded entry's update listener already reloads."""
        if entry.data[CONF_BED_ID] not in self._beds:
            return self.async_abort(reason="bed_not_on_account")
        changed = self.hass.config_entries.async_update_entry(
            entry, data={**entry.data, CONF_APP_LOGIN: self._app_login}
        )
        if not changed or not entry.update_listeners:
            self.hass.config_entries.async_schedule_reload(entry.entry_id)
        return self.async_abort(reason=reason)

    @staticmethod
    def _password_fields(keep: bool) -> dict[Any, Any]:
        return {
            vol.Required(CONF_PASSWORD): selector.TextSelector(
                selector.TextSelectorConfig(
                    type=selector.TextSelectorType.PASSWORD,
                    autocomplete="current-password",
                )
            ),
            vol.Required(CONF_KEEP_PASSWORD, default=keep): bool,
        }

    async def async_step_bed_login(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the app login of anyone on the bed."""
        errors: dict[str, str] = {}
        email = ""
        if user_input is not None:
            email = user_input[CONF_EMAIL].strip()
            if await self._app_sign_in(email, user_input, errors):
                if not self._beds:
                    return self.async_abort(reason="no_bed_sides")
                if vacation := user_input.get(CONF_VACATION_ENTITY):
                    self._bed_options = {CONF_VACATION_ENTITY: vacation}
                return await self.async_step_bed_choose()
        return self.async_show_form(
            step_id="bed_login",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_EMAIL, default=email): str,
                    **self._password_fields(keep=False),
                    vol.Optional(CONF_VACATION_ENTITY): VACATION_SELECTOR,
                }
            ),
            errors=errors,
        )

    async def async_step_bed_choose(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Add the bed, asking which one only if there are several."""
        if user_input is None and len(self._beds) > 1:
            names = {bed.id: bed.name for bed in self._beds.values()}
            return self.async_show_form(
                step_id="bed_choose",
                data_schema=vol.Schema({vol.Required(CONF_BED_ID): vol.In(names)}),
            )
        bed_id = user_input[CONF_BED_ID] if user_input else next(iter(self._beds))
        await self.async_set_unique_id(f"bed_{bed_id}")
        self._abort_if_unique_id_configured()
        return self.async_create_entry(
            title=self._beds[bed_id].name,
            data={CONF_BED_ID: bed_id, CONF_APP_LOGIN: self._app_login},
            options=self._bed_options,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change a bed's app login."""
        errors: dict[str, str] = {}
        entry = self._get_reconfigure_entry()
        if CONF_BED_ID not in entry.data:
            return self.async_abort(reason="reconfigure_bed_only")
        login = entry.data[CONF_APP_LOGIN]
        email = login[CONF_EMAIL]
        if user_input is not None:
            email = user_input[CONF_EMAIL].strip()
            if await self._app_sign_in(email, user_input, errors):
                return self._save_app_login(entry, "app_login_saved")
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_EMAIL, default=email): str,
                    **self._password_fields(CONF_PASSWORD in login),
                }
            ),
            errors=errors,
        )

    async def async_step_bed_reauth(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the app password again."""
        errors: dict[str, str] = {}
        assert self._reauth_entry is not None
        login = self._reauth_entry.data[CONF_APP_LOGIN]
        if user_input is not None and await self._app_sign_in(
            login[CONF_EMAIL], user_input, errors
        ):
            return self._save_app_login(self._reauth_entry, "reauth_successful")
        return self.async_show_form(
            step_id="bed_reauth",
            data_schema=vol.Schema(self._password_fields(CONF_PASSWORD in login)),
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
        if CONF_BED_ID in self.config_entry.data:
            return await self.async_step_bed()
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
        schema = vol.Schema(fields)
        return self.async_show_form(
            step_id="init",
            data_schema=schema,
            errors=errors,
        )

    async def async_step_bed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose what puts a bed on vacation."""
        if user_input is not None:
            return self.async_create_entry(title="", data=user_input)
        vacation = self.config_entry.options.get(CONF_VACATION_ENTITY)
        field = vol.Optional(
            CONF_VACATION_ENTITY, description={"suggested_value": vacation}
        )
        return self.async_show_form(
            step_id="bed", data_schema=vol.Schema({field: VACATION_SELECTOR})
        )
