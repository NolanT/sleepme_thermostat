"""Tests for bed entries: the app login, who is active, and vacation handling."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
from datetime import timedelta
from unittest.mock import patch

import pytest
from custom_components.sleepme_thermostat import app_api
from custom_components.sleepme_thermostat.app_api import AppError, Bed, SleepMeAppClient
from custom_components.sleepme_thermostat.const import DOMAIN
from custom_components.sleepme_thermostat.diagnostics import (
    async_get_config_entry_diagnostics,
)
from homeassistant.config_entries import (
    SOURCE_RECONFIGURE,
    SOURCE_USER,
    ConfigEntryState,
)
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import entity_registry as er
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util

from tests.common import MockConfigEntry, async_fire_time_changed

VAC = "input_boolean.vacation_mode"
PW = {"me@x.y": "pw-me", "jo@x.y": "pw-jo"}
IDS = {"me@x.y": "me", "jo@x.y": "jo"}


def tok(sub, n):
    body = base64.urlsafe_b64encode(json.dumps({"sub": sub, "n": n}).encode())
    return f"h.{body.decode().rstrip('=')}.s"


class Fake:
    """A pretend SleepMe with real sign-in math."""

    def __init__(self):
        self.active = {"A": "me", "B": "jo"}
        self.puts = []
        self.n = 0
        self.refresh_ok = True
        self.rotate = None
        self.put_mode = "ok"
        self.down = False
        self.srp = {}
        self.valid = {}
        self.logins = 0
        self.confirm_ok = True
        self.devices = {"dk-me": "me", "dk-jo": "jo"}
        self.type = "double"
        self.asdict = False
        self.refresh_kind = "NotAuthorizedException"
        self.delay = 0
        self.names = {"me": "Max", "jo": "Jo"}
        self.bed_ids = ["b1"]

    def beds(self):
        side = lambda k, p: {
            "claimed_user": {"id": self.active[k]}
            if self.asdict and self.active[k]
            else self.active[k],
            "spaces": [{"name": p}] if p else [],
        }
        return [
            {
                "id": bed_id,
                "name": "Test Bed",
                "type": self.type,
                "entitled_users": [
                    {"id": who, "given_name": name} for who, name in self.names.items()
                ],
                "side_a": side("A", "Left Pad"),
                "side_b": side("B", ""),
            }
            for bed_id in self.bed_ids
        ]

    def issue(self, sub, refresh=True):
        self.n += 1
        t = tok(sub, self.n)
        self.valid[t] = sub
        return {
            "AuthenticationResult": {
                "AccessToken": t,
                "ExpiresIn": 3600,
                **({"RefreshToken": f"r-{sub}"} if refresh else {}),
            }
        }

    def renew(self, sub):
        out = self.issue(sub, False)
        if self.rotate:
            out["AuthenticationResult"]["RefreshToken"] = self.rotate
        return out

    async def request(self, client, method, url, **kw):
        await asyncio.sleep(self.delay)
        if self.down:
            raise AppError("no answer")
        if url == app_api.LOGIN_PAGE:
            return (200, b'x AWS_COGNITO_CLIENT_ID:"cid" y')
        body = json.loads(kw["data"]) if "data" in kw else None
        if url == app_api.COGNITO:
            c, o = self.cognito(kw["headers"]["X-Amz-Target"].split(".")[1], body)
            return (c, json.dumps(o).encode())
        sub = self.valid.get(kw["headers"]["Authorization"][7:])
        if not sub:
            return (401, b"{}")
        if method == "GET" and url.endswith("/app/beds"):
            return (200, json.dumps(self.beds()).encode())
        assert method == "PUT" and url.endswith("/app/beds/b1/claims"), url
        self.puts.append((sub, body))
        if self.put_mode == "error":
            return (500, b"{}")
        if self.put_mode != "ignored":
            self.active = dict(body)
        if self.put_mode == "lost":
            self.put_mode = "ok"
            raise AppError("lost answer")
        return (200, b"{}")

    def cognito(self, act, b):
        no = (400, {"__type": "NotAuthorizedException"})
        if act in ("ConfirmDevice", "ForgetDevice"):
            sub, key = self.valid[b["AccessToken"]], b["DeviceKey"]
            if act == "ForgetDevice":
                assert self.devices.pop(key) == sub
                return (200, {})
            if not self.confirm_ok:
                return no
            config = b["DeviceSecretVerifierConfig"]
            assert len(base64.b64decode(config["PasswordVerifier"])) > 300
            assert base64.b64decode(config["Salt"])
            self.devices[key] = sub
            return (200, {"UserConfirmationNecessary": False})
        assert b["ClientId"] == "cid"
        if act == "InitiateAuth" and b["AuthFlow"] == "REFRESH_TOKEN_AUTH":
            sub = b["AuthParameters"]["REFRESH_TOKEN"].split("-")[1]
            # The real service refuses a renewal without the registered device.
            if self.devices.get(b["AuthParameters"]["DEVICE_KEY"]) != sub:
                return no
            return (
                (200, self.renew(sub))
                if self.refresh_ok
                else (400, {"__type": self.refresh_kind})
            )
        if act == "InitiateAuth":
            e = b["AuthParameters"]["USERNAME"]
            A = int(b["AuthParameters"]["SRP_A"], 16)
            if e not in PW:
                return no
            uid = IDS[e]
            salt = secrets.randbits(128)
            x = int.from_bytes(
                app_api._sha(
                    app_api._pad(salt)
                    + app_api._sha(f"{app_api.POOL}{uid}:{PW[e]}".encode())
                ),
                "big",
            )
            v = pow(2, x, app_api.N)
            y = secrets.randbits(1024)
            B = (app_api.K * v + pow(2, y, app_api.N)) % app_api.N
            blk = base64.b64encode(secrets.token_bytes(32)).decode()
            self.srp[uid] = (A, B, v, y, blk)
            return (
                200,
                {
                    "ChallengeName": "PASSWORD_VERIFIER",
                    "ChallengeParameters": {
                        "SRP_B": f"{B:x}",
                        "SALT": f"{salt:x}",
                        "USER_ID_FOR_SRP": uid,
                        "SECRET_BLOCK": blk,
                    },
                },
            )
        r = b["ChallengeResponses"]
        uid = r["USERNAME"]
        A, B, v, y, blk = self.srp[uid]
        u = int.from_bytes(app_api._sha(app_api._pad(A) + app_api._pad(B)), "big")
        S = pow(A * pow(v, u, app_api.N), y, app_api.N)
        key = hmac.new(
            hmac.new(app_api._pad(u), app_api._pad(S), hashlib.sha256).digest(),
            b"Caldera Derived Key\x01",
            hashlib.sha256,
        ).digest()[:16]
        good = base64.b64encode(
            hmac.new(
                key,
                app_api.POOL.encode()
                + uid.encode()
                + base64.b64decode(blk)
                + r["TIMESTAMP"].encode(),
                hashlib.sha256,
            ).digest()
        ).decode()
        if good != r["PASSWORD_CLAIM_SIGNATURE"]:
            return no
        self.logins += 1
        self.refresh_ok = True
        out = self.issue(uid)
        out["AuthenticationResult"]["NewDeviceMetadata"] = {
            "DeviceKey": f"dk-{uid}-{self.logins}",
            "DeviceGroupKey": "group",
        }
        return (200, out)


@pytest.fixture
def fake(mock_sleepme_client):
    server = Fake()

    async def request(client, method, url, **kw):
        return await server.request(client, method, url, **kw)

    with patch.object(SleepMeAppClient, "_request", request):
        yield server


LEFT, RIGHT = "select.test_bed_left_pad_pad", "select.test_bed_side_b"
STORE = f"{DOMAIN}.e_bed.bed"


def login(**extra):
    return {
        "email": "me@x.y",
        "client_id": "cid",
        "refresh_token": "r-me",
        "device_key": "dk-me",
        **extra,
    }


def make_pad(hass, **kw):
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id="dev-me",
        title="Dock Pro me",
        entry_id="e_pad",
        **{
            "version": 5,
            "minor_version": 2,
            "data": {"api_token": "t", "device_id": "dev-me", "model": "DP700NA"},
            **kw,
        },
    )
    entry.add_to_hass(hass)
    return entry


async def setup(hass, vac=True, ok=True, **extra):
    entry = MockConfigEntry(
        domain=DOMAIN,
        version=5,
        minor_version=2,
        unique_id="bed_b1",
        title="Test Bed",
        entry_id="e_bed",
        data={"bed_id": "b1", "app_login": login(**extra)},
        options={"vacation_entity": VAC} if vac else {},
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id) is ok
    await hass.async_block_till_done()
    return entry


async def vac(hass, state):
    hass.states.async_set(VAC, state)
    await hass.async_block_till_done()


async def poll(hass, freezer):
    freezer.tick(timedelta(minutes=5, seconds=1))
    async_fire_time_changed(hass, dt_util.utcnow())
    await hass.async_block_till_done(wait_background_tasks=True)


async def reload(hass, entry):
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()


def sides(hass):
    return tuple(getattr(hass.states.get(e), "state", None) for e in (LEFT, RIGHT))


async def choose(hass, entity_id, option):
    await hass.services.async_call(
        "select",
        "select_option",
        {"entity_id": entity_id, "option": option},
        blocking=True,
    )


def notes(hass):
    return list(hass.data.get("persistent_notification", {}))


async def start_add(hass):
    r = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert r["menu_options"] == ["pad", "bed_login"]
    return r["flow_id"]


async def add_bed(hass, **user):
    flow = await start_add(hass)
    configure = hass.config_entries.flow.async_configure
    await configure(flow, {"next_step_id": "bed_login"})
    r = await configure(flow, {"keep_password": False, **user})
    await hass.async_block_till_done()
    return r


# Adding and changing


async def test_first_entry_is_a_pad_then_both_are_offered(hass, fake):
    r = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert r["step_id"] == "user"
    make_pad(hass)
    flow = await start_add(hass)
    r = await hass.config_entries.flow.async_configure(flow, {"next_step_id": "pad"})
    assert r["step_id"] == "user"


async def test_add_bed(hass, fake):
    make_pad(hass)
    r = await add_bed(hass, email="me@x.y", password="pw-me", vacation_entity=VAC)
    entry = r["result"]
    assert entry.title == "Test Bed" and entry.options == {"vacation_entity": VAC}
    assert entry.unique_id == "bed_b1" and entry.minor_version == 2
    assert "pw-me" not in json.dumps(dict(entry.data))
    assert sides(hass) == ("Max", "Jo") and fake.puts == []
    assert hass.states.get(LEFT).attributes["options"] == ["Nobody", "Max", "Jo"]
    r = await add_bed(hass, email="jo@x.y", password="pw-jo")
    assert r["reason"] == "already_configured"


async def test_add_bed_keeps_password_if_asked(hass, fake):
    make_pad(hass)
    r = await add_bed(hass, email="me@x.y", password="pw-me", keep_password=True)
    assert r["result"].data["app_login"]["password"] == "pw-me"


async def test_choose_between_beds(hass, fake):
    make_pad(hass)
    fake.bed_ids = ["b0", "b1"]
    r = await add_bed(hass, email="me@x.y", password="pw-me")
    assert r["step_id"] == "bed_choose"
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {"bed_id": "b1"})
    assert r["result"].data["bed_id"] == "b1"


async def test_login_failures(hass, fake):
    make_pad(hass)
    r = await add_bed(hass, email="me@x.y", password="wrong")
    assert r["errors"] == {"base": "invalid_app_login"}
    fake.down = True
    r = await add_bed(hass, email="me@x.y", password="pw-me")
    assert r["errors"] == {"base": "cannot_connect"}
    fake.down, fake.type = False, "single"
    r = await add_bed(hass, email="me@x.y", password="pw-me")
    assert r["reason"] == "no_bed_sides"


async def reconfigure(hass, entry, **user):
    r = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id}
    )
    if user:
        r = await hass.config_entries.flow.async_configure(r["flow_id"], user)
        await hass.async_block_till_done()
    return r


async def test_change_to_the_other_persons_login(hass, fake):
    entry = await setup(hass, password="pw-me")
    r = await reconfigure(
        hass, entry, email="jo@x.y", password="pw-jo", keep_password=False
    )
    assert r["reason"] == "app_login_saved"
    saved = entry.data["app_login"]
    assert saved["email"] == "jo@x.y" and "password" not in saved
    await choose(hass, LEFT, "Nobody")
    assert fake.puts == [("jo", {"A": None, "B": "jo"})]


async def test_login_without_this_bed_is_refused(hass, fake):
    entry = await setup(hass)
    fake.bed_ids = ["b2"]
    r = await reconfigure(
        hass, entry, email="jo@x.y", password="pw-jo", keep_password=False
    )
    assert r["reason"] == "bed_not_on_account"
    assert entry.data["app_login"]["email"] == "me@x.y"


async def test_pad_has_nothing_to_reconfigure(hass, fake):
    r = await reconfigure(hass, make_pad(hass))
    assert r["reason"] == "reconfigure_bed_only"


async def test_screens_can_be_shown(hass, fake, hass_client):
    """Fetch every new screen the way the browser does."""
    assert await async_setup_component(hass, "config", {})
    await setup(hass)
    fake.bed_ids = ["b1", "b2"]
    web = await hass_client()

    async def post(path, data):
        resp = await web.post(f"/api/config/config_entries/{path}", json=data)
        assert resp.status == 200, await resp.text()
        return await resp.json()

    fields = lambda r: [f["name"] for f in r["data_schema"]]
    r = await post("options/flow", {"handler": "e_bed"})
    assert r["step_id"] == "bed" and fields(r) == ["vacation_entity"]
    assert r["data_schema"][0]["description"] == {"suggested_value": VAC}
    r = await post("flow", {"handler": DOMAIN, "entry_id": "e_bed"})
    assert r["step_id"] == "reconfigure"
    assert fields(r) == ["email", "password", "keep_password"]
    r = await post("flow", {"handler": DOMAIN})
    assert r["type"] == "menu"
    r = await post(f"flow/{r['flow_id']}", {"next_step_id": "bed_login"})
    assert fields(r) == ["email", "password", "keep_password", "vacation_entity"]
    r = await post(
        f"flow/{r['flow_id']}",
        {"email": "jo@x.y", "password": "pw-jo", "keep_password": False},
    )
    assert r["step_id"] == "bed_choose" and len(r["data_schema"][0]["options"]) == 2


async def test_upgrade_removes_the_per_pad_login_and_switch(
    hass, fake, hass_storage, mock_sleepme_client
):
    old_store = f"{DOMAIN}.e_pad.active_side"
    hass_storage[old_store] = {"version": 1, "key": old_store, "data": {}}
    pad = make_pad(
        hass,
        minor_version=1,
        data={
            "api_token": "t",
            "device_id": "dev-me",
            "model": "DP700NA",
            "app_login": login(password="pw-me", side="A"),
        },
        options={"scan_interval": 45, "vacation_entity": VAC},
    )
    registry = er.async_get(hass)
    for platform, suffix in (("switch", "active_side"), ("climate", "thermostat")):
        registry.async_get_or_create(
            platform, DOMAIN, f"{DOMAIN}_dev-me_{suffix}", config_entry=pad
        )
    before = registry.async_get_entity_id(
        "climate", DOMAIN, f"{DOMAIN}_dev-me_thermostat"
    )
    assert await hass.config_entries.async_setup(pad.entry_id)
    await hass.async_block_till_done()
    assert "app_login" not in pad.data and pad.data["api_token"] == "t"
    assert pad.options == {"scan_interval": 45} and pad.minor_version == 2
    assert old_store not in hass_storage
    switch = f"{DOMAIN}_dev-me_active_side"
    assert registry.async_get_entity_id("switch", DOMAIN, switch) is None
    assert hass.states.get(before).state != "unavailable"


# Reading and choosing


async def test_choose_people(hass, fake):
    await setup(hass, vac=False)
    # One login controls the other person's side too.
    await choose(hass, RIGHT, "Nobody")
    assert fake.active == {"A": "me", "B": None} and sides(hass) == ("Max", "Nobody")
    await choose(hass, RIGHT, "Jo")
    assert fake.active == {"A": "me", "B": "jo"}
    n = len(fake.puts)
    await choose(hass, RIGHT, "Jo")
    assert len(fake.puts) == n and {sub for sub, _ in fake.puts} == {"me"}


async def test_moving_sides_is_one_change(hass, fake):
    await setup(hass, vac=False)
    await choose(hass, RIGHT, "Max")
    assert fake.puts == [("me", {"A": None, "B": "me"})]
    assert sides(hass) == ("Nobody", "Max")
    await choose(hass, LEFT, "Jo")
    assert fake.active == {"A": "jo", "B": "me"} and sides(hass) == ("Jo", "Max")


async def test_failed_choice_is_reported(hass, fake):
    await setup(hass, vac=False)
    fake.put_mode = "ignored"
    with pytest.raises(HomeAssistantError, match="did not apply"):
        await choose(hass, LEFT, "Nobody")
    assert sides(hass) == ("Max", "Jo")
    fake.valid.clear()
    fake.refresh_ok = False
    with pytest.raises(HomeAssistantError, match="expired"):
        await choose(hass, LEFT, "Nobody")
    (f,) = hass.config_entries.flow.async_progress()
    assert f["step_id"] == "bed_reauth"


async def test_stranger_and_same_names(hass, fake):
    fake.names = {"me": "Sam", "jo": "Sam", "x": None}
    fake.active["B"] = "gone"
    await setup(hass, vac=False)
    options = hass.states.get(LEFT).attributes["options"]
    assert options == ["Nobody", "Sam", "Sam 2", "Person"]
    assert sides(hass) == ("Sam", "unknown")
    await choose(hass, LEFT, "Sam 2")
    assert fake.active == {"A": "jo", "B": "gone"}


@pytest.mark.parametrize(
    "change",
    [
        {"side_a": {}},
        {"side_a": {"claimed_user": 5}},
        {"side_b": None},
        {"side_a": {"claimed_user": {"name": "x"}}},
        {"entitled_users": [{"given_name": "x"}]},
    ],
)
def test_odd_bed_data_is_refused(change):
    raw = {**Fake().beds()[0], **change}
    with pytest.raises(AppError):
        Bed.parse(raw)


async def test_reports_action_refuses_a_bed(hass, fake):
    await setup(hass)
    with pytest.raises(ServiceValidationError, match="not found"):
        await hass.services.async_call(
            DOMAIN,
            "get_sleep_reports",
            {"config_entry_id": "e_bed"},
            blocking=True,
            return_response=True,
        )


# Signing in


async def test_starts_once_sleepme_answers(hass, fake):
    fake.down = True
    entry = await setup(hass, ok=False)
    assert entry.state is ConfigEntryState.SETUP_RETRY
    fake.down = False
    await reload(hass, entry)
    assert sides(hass) == ("Max", "Jo")


async def test_diagnostics_hide_the_login(hass, fake):
    entry = await setup(hass, password="pw-me")
    data = await async_get_config_entry_diagnostics(hass, entry)
    assert data["last_sign_in"] == "renewed"
    text = json.dumps(data, default=str)
    for secret in ("pw-me", "me@x.y", "r-me", "b1", "Max"):
        assert secret not in text


async def test_renewed_token_survives_restart_without_reload(hass, fake, freezer):
    entry = await setup(hass, vac=False)
    before = entry.runtime_data
    fake.valid.clear()
    fake.rotate = "r2-me"
    await poll(hass, freezer)
    assert entry.runtime_data is before
    assert entry.data["app_login"]["refresh_token"] == "r-me"
    await reload(hass, entry)
    assert entry.runtime_data.client.refresh_token == "r2-me"


async def test_login_renews_without_saved_password(hass, fake):
    make_pad(hass)
    r = await add_bed(hass, email="me@x.y", password="pw-me")
    entry = r["result"]
    saved = entry.data["app_login"]
    assert saved["device_key"] == "dk-me-1" and "password" not in saved
    await reload(hass, entry)
    assert sides(hass) == ("Max", "Jo") and fake.logins == 1


async def test_new_sign_in_replaces_its_old_device(hass, fake):
    fake.refresh_ok = False
    entry = await setup(hass, vac=False, password="pw-me")
    assert sides(hass) == ("Max", "Jo") and fake.logins == 1
    assert fake.devices == {"dk-me-1": "me", "dk-jo": "jo"}
    assert entry.runtime_data.client.last_sign_in == "password"
    await reload(hass, entry)
    assert fake.logins == 1 and entry.runtime_data.client.device_key == "dk-me-1"


async def test_unregistered_device_does_not_break_sign_in(hass, fake):
    fake.confirm_ok = False
    entry = await setup(hass, vac=False, password="pw-me", device_key=None)
    assert sides(hass) == ("Max", "Jo")
    assert entry.runtime_data.client.device_key is None


async def test_expired_sign_in_asks_for_app_password(hass, fake, freezer, caplog):
    entry = await setup(hass, vac=False)
    fake.valid.clear()
    await poll(hass, freezer)
    assert sides(hass) == ("Max", "Jo")
    fake.valid.clear()
    fake.refresh_ok = False
    await poll(hass, freezer)
    (f,) = hass.config_entries.flow.async_progress()
    assert f["context"]["source"] == "reauth" and f["step_id"] == "bed_reauth"
    configure = hass.config_entries.flow.async_configure
    r = await configure(f["flow_id"], {"password": "nope", "keep_password": False})
    assert r["errors"] == {"base": "invalid_app_login"}
    r = await configure(f["flow_id"], {"password": "pw-me", "keep_password": False})
    assert r["reason"] == "reauth_successful"
    await hass.async_block_till_done()
    assert "password" not in entry.data["app_login"]
    assert sides(hass) == ("Max", "Jo")
    for secret in ("pw-me", "r-me", *fake.valid):
        assert secret not in caplog.text


async def test_expired_at_startup_can_be_signed_in_again(hass, fake):
    fake.refresh_ok = False
    entry = await setup(hass, ok=False)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    (f,) = hass.config_entries.flow.async_progress()
    await hass.config_entries.flow.async_configure(
        f["flow_id"], {"password": "pw-me", "keep_password": False}
    )
    await hass.async_block_till_done()
    assert sides(hass) == ("Max", "Jo")


async def test_other_sign_in_error_is_not_reauth(hass, fake, freezer):
    await setup(hass, vac=False)
    fake.valid.clear()
    fake.refresh_ok, fake.refresh_kind = (False, "TooManyRequestsException")
    await poll(hass, freezer)
    assert sides(hass) == ("unavailable", "unavailable")
    assert not hass.config_entries.flow.async_progress()


# Vacation


@pytest.mark.parametrize("asdict", [False, True])
@pytest.mark.parametrize(
    "active",
    [
        {"A": "me", "B": "jo"},
        {"A": "jo", "B": "me"},
        {"A": "me", "B": None},
        {"A": None, "B": "me"},
    ],
)
async def test_vacation_puts_the_same_people_back(hass, fake, asdict, active):
    fake.asdict, fake.active = asdict, dict(active)
    hass.states.async_set(VAC, "off")
    await setup(hass)
    await vac(hass, "on")
    assert fake.active == {"A": None, "B": None} and len(fake.puts) == 1
    assert sides(hass) == ("Nobody", "Nobody")
    await vac(hass, "off")
    assert fake.active == active and len(fake.puts) == 2


async def test_installed_during_vacation_already_off(hass, fake):
    fake.active = {"A": None, "B": None}
    hass.states.async_set(VAC, "on")
    await setup(hass)
    await vac(hass, "off")
    assert fake.puts == []


async def test_choice_made_during_vacation_wins(hass, fake):
    hass.states.async_set(VAC, "off")
    await setup(hass)
    await vac(hass, "on")
    await choose(hass, LEFT, "Jo")
    await vac(hass, "off")
    # Jo stays where they were put, and isn't also put back on the other side.
    assert fake.active == {"A": "jo", "B": None}


async def test_unavailable_ignored_and_repeat(hass, fake):
    hass.states.async_set(VAC, "on")
    await setup(hass)
    assert fake.active["A"] is None and len(fake.puts) == 1
    for s in ("unavailable", "unknown", "on"):
        await vac(hass, s)
    assert len(fake.puts) == 1
    await vac(hass, "off")
    assert fake.active == {"A": "me", "B": "jo"}


async def test_restart_remembers(hass, fake):
    hass.states.async_set(VAC, "off")
    entry = await setup(hass)
    await vac(hass, "on")
    assert await hass.config_entries.async_unload(entry.entry_id)
    hass.states.async_set(VAC, "off")
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert fake.active == {"A": "me", "B": "jo"}


async def test_lost_answer_still_restores(hass, fake, freezer):
    hass.states.async_set(VAC, "off")
    await setup(hass)
    fake.put_mode = "lost"
    await vac(hass, "on")
    assert fake.active["A"] is None and sides(hass)[0] == "unavailable"
    await poll(hass, freezer)
    assert sides(hass) == ("Nobody", "Nobody") and len(fake.puts) == 1
    await vac(hass, "off")
    assert fake.active == {"A": "me", "B": "jo"}


async def test_failure_retries_notifies_clears(hass, fake, freezer):
    hass.states.async_set(VAC, "off")
    await setup(hass)
    fake.put_mode = "error"
    await vac(hass, "on")
    assert len(fake.puts) == 1 and not notes(hass)
    await poll(hass, freezer)
    await poll(hass, freezer)
    assert len(fake.puts) == 3 and notes(hass) == [f"{DOMAIN}_e_bed_bed"]
    fake.put_mode = "ok"
    await poll(hass, freezer)
    assert fake.active["A"] is None and not notes(hass)
    n = len(fake.puts)
    await poll(hass, freezer)
    assert len(fake.puts) == n


async def test_ignored_put_is_not_success(hass, fake):
    hass.states.async_set(VAC, "off")
    await setup(hass)
    fake.put_mode = "ignored"
    await vac(hass, "on")
    assert sides(hass) == ("unavailable", "unavailable")


async def test_vacation_cancelled_before_it_applied(hass, fake, freezer):
    hass.states.async_set(VAC, "off")
    await setup(hass)
    fake.down = True
    await vac(hass, "on")
    await vac(hass, "off")
    fake.down = False
    await poll(hass, freezer)
    assert fake.active == {"A": "me", "B": "jo"} and fake.puts == []


async def test_quick_return_and_leave_keeps_resume(hass, fake):
    hass.states.async_set(VAC, "off")
    await setup(hass)
    await vac(hass, "on")
    fake.down = True
    await vac(hass, "off")
    await vac(hass, "on")
    fake.down = False
    await vac(hass, "off")
    assert fake.active == {"A": "me", "B": "jo"}


async def test_vacation_chosen_in_options_and_entry_removed(hass, fake, hass_storage):
    hass.states.async_set(VAC, "off")
    entry = await setup(hass, vac=False)
    r = await hass.config_entries.options.async_init(entry.entry_id)
    await hass.config_entries.options.async_configure(
        r["flow_id"], {"vacation_entity": VAC}
    )
    await hass.async_block_till_done()
    await vac(hass, "on")
    assert fake.active["A"] is None and STORE in hass_storage
    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert STORE not in hass_storage
