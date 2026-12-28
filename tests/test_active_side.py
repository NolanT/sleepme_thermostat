"""Tests for the app login, the active-side switch and vacation handling."""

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
from homeassistant.config_entries import SOURCE_RECONFIGURE, ConfigEntryState
from homeassistant.exceptions import HomeAssistantError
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
        self.device = {
            "A": {"id": "x", "serial_no": "sn-me"},
            "B": {"id": "y", "serial_no": "sn-jo"},
        }

    def beds(self):
        side = lambda k, p: {
            "claimed_user": {"id": self.active[k]}
            if self.asdict and self.active[k]
            else self.active[k],
            "spaces": [{"name": p, "devices": [self.device[k]]}],
        }
        return [
            {
                "id": "b1",
                "name": "Test Bed",
                "type": self.type,
                "side_a": side("A", "Left Pad"),
                "side_b": side("B", "Right Pad"),
            }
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


def make(hass, who="me", vac=True, login=True, serial=None, model="DP700NA", **extra):
    data = {
        "api_token": "t",
        "device_id": f"dev-{who}",
        "model": model,
        "serial_number": serial or f"SN-{who.upper()}",
        "mac_address": None,
    }
    if login:
        data["app_login"] = {
            "email": f"{who}@x.y",
            "user_id": who,
            "client_id": "cid",
            "refresh_token": f"r-{who}",
            "device_key": f"dk-{who}",
            "bed_id": "b1",
            "side": {"me": "A", "jo": "B"}[who],
            **extra,
        }
    entry = MockConfigEntry(
        domain=DOMAIN,
        version=5,
        unique_id=f"dev-{who}",
        title=f"Dock Pro {who}",
        entry_id=f"e_{who}",
        data=data,
        options={"vacation_entity": VAC} if vac and login else {},
    )
    entry.add_to_hass(hass)
    return entry


async def setup(hass, *whos, **kw):
    entries = [make(hass, w, **kw) for w in whos]
    assert await hass.config_entries.async_setup(entries[0].entry_id)
    await hass.async_block_till_done()
    return entries


async def vac(hass, state):
    hass.states.async_set(VAC, state)
    await hass.async_block_till_done()


async def poll(hass, freezer):
    freezer.tick(timedelta(minutes=5, seconds=1))
    async_fire_time_changed(hass, dt_util.utcnow())
    await hass.async_block_till_done(wait_background_tasks=True)


def sw(hass, who="me"):
    state = hass.states.get(f"switch.dock_pro_{who}_active_side")
    return state and state.state


def notes(hass):
    return list(hass.data.get("persistent_notification", {}))


async def reconfigure(hass, entry, **user):
    r = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id}
    )
    if user:
        r = await hass.config_entries.flow.async_configure(
            r["flow_id"], {"keep_password": False, **user}
        )
        await hass.async_block_till_done()
    return r


async def test_no_login_changes_nothing(hass, fake):
    (entry,) = await setup(hass, "me", login=False)
    assert sw(hass) is None and fake.n == 0
    r = await hass.config_entries.options.async_init(entry.entry_id)
    assert [str(k) for k in r["data_schema"].schema] == ["scan_interval"]


async def test_login_finds_side_by_serial(hass, fake):
    me, jo = await setup(hass, "me", "jo", login=False)
    r = await reconfigure(hass, me, email="me@x.y", password="wrong")
    assert r["errors"] == {"base": "invalid_app_login"}
    r = await hass.config_entries.flow.async_configure(
        r["flow_id"], {"email": "me@x.y", "password": "pw-me", "keep_password": False}
    )
    assert r["reason"] == "app_login_saved"
    await hass.async_block_till_done()
    assert me.data["app_login"]["side"] == "A" and "pw-me" not in json.dumps(
        dict(me.data)
    )
    assert me.data["api_token"] == "t" and sw(hass) == "on" and (sw(hass, "jo") is None)
    r = await reconfigure(
        hass, jo, email="jo@x.y", password="pw-jo", keep_password=True
    )
    assert (
        jo.data["app_login"]["side"] == "B"
        and jo.data["app_login"]["password"] == "pw-jo"
    )
    assert sw(hass, "jo") == "on" and fake.puts == []


async def test_login_asks_for_side_when_unmatched(hass, fake):
    (me,) = await setup(hass, "me", login=False, serial="OTHER")
    r = await reconfigure(hass, me, email="me@x.y", password="pw-me")
    assert r["step_id"] == "app_side"
    await hass.config_entries.flow.async_configure(r["flow_id"], {"side": "b1|A"})
    await hass.async_block_till_done()
    assert me.data["app_login"]["side"] == "A" and sw(hass) == "on"


async def test_login_failures(hass, fake):
    (me,) = await setup(hass, "me", login=False)
    fake.down = True
    r = await reconfigure(hass, me, email="me@x.y", password="pw-me")
    assert r["errors"] == {"base": "cannot_connect"}
    fake.down, fake.type = (False, "single")
    r = await reconfigure(hass, me, email="me@x.y", password="pw-me")
    assert r["reason"] == "no_bed_sides"


async def test_tracker_has_no_app_login(
    hass, fake, tracker_status, mock_sleepme_client
):
    mock_sleepme_client.get_device_status.return_value = tracker_status
    (me,) = await setup(hass, "me", login=False, model="ST501NA")
    assert (await reconfigure(hass, me))["reason"] == "active_side_dock_only"


async def test_remove_login(hass, fake, hass_storage):
    hass.states.async_set(VAC, "off")
    (me,) = await setup(hass, "me")
    await vac(hass, "on")
    key = f"{DOMAIN}.e_me.active_side"
    assert key in hass_storage
    r = await reconfigure(hass, me)
    assert r["menu_options"] == ["app_login", "app_remove"]
    r = await hass.config_entries.flow.async_configure(
        r["flow_id"], {"next_step_id": "app_remove"}
    )
    await hass.async_block_till_done()
    assert (
        r["reason"] == "app_login_removed"
        and "app_login" not in me.data
        and (VAC not in me.options.values())
    )
    assert key not in hass_storage and me.state is ConfigEntryState.LOADED


async def test_screens_can_be_shown(hass, fake, hass_client):
    """Fetch every new screen the way the browser does."""
    assert await async_setup_component(hass, "config", {})
    me = make(hass, "me")
    make(hass, "jo", login=False, serial="OTHER")
    assert await hass.config_entries.async_setup(me.entry_id)
    await hass.async_block_till_done()
    web = await hass_client()

    async def post(path, data):
        resp = await web.post(f"/api/config/config_entries/{path}", json=data)
        assert resp.status == 200, await resp.text()
        return await resp.json()

    r = await post("options/flow", {"handler": "e_me"})
    field = next(f for f in r["data_schema"] if f["name"] == "vacation_entity")
    assert field["selector"]["entity"] and field["description"] == {
        "suggested_value": VAC
    }
    r = await post("flow", {"handler": DOMAIN, "entry_id": "e_me"})
    assert r["type"] == "menu"
    r = await post(f"flow/{r['flow_id']}", {"next_step_id": "app_login"})
    assert [f["name"] for f in r["data_schema"]] == [
        "email",
        "password",
        "keep_password",
    ]
    r = await post("flow", {"handler": DOMAIN, "entry_id": "e_jo"})
    r = await post(
        f"flow/{r['flow_id']}",
        {"email": "jo@x.y", "password": "pw-jo", "keep_password": False},
    )
    assert r["step_id"] == "app_side" and len(r["data_schema"][0]["options"]) == 2


async def test_app_api_down_leaves_thermostat_working(hass, fake, freezer):
    fake.down = True
    (me,) = await setup(hass, "me")
    assert me.state is ConfigEntryState.LOADED and sw(hass) == "unavailable"
    assert hass.states.get("climate.dock_pro_me").state != "unavailable"
    fake.down = False
    await poll(hass, freezer)
    assert sw(hass) == "on"


async def test_diagnostics_hide_the_login(hass, fake):
    (me,) = await setup(hass, "me", password="pw-me")
    text = json.dumps(await async_get_config_entry_diagnostics(hass, me), default=str)
    for secret in ("pw-me", "me@x.y", "r-me", "b1"):
        assert secret not in text


@pytest.mark.parametrize(
    "change",
    [
        {"side_a": {}},
        {"side_a": {"claimed_user": 5}},
        {"side_b": None},
        {"side_a": {"claimed_user": {"name": "x"}}},
    ],
)
def test_odd_bed_data_is_refused(change):
    raw = {**Fake().beds()[0], **change}
    with pytest.raises(AppError):
        Bed.parse(raw)


async def test_renewed_token_survives_restart_without_reload(hass, fake, freezer):
    (me,) = await setup(hass, "me", vac=False)
    before = me.runtime_data
    fake.valid.clear()
    fake.rotate = "r2-me"
    await poll(hass, freezer)
    assert me.runtime_data is before and me.data["app_login"]["refresh_token"] == "r-me"
    await hass.config_entries.async_reload(me.entry_id)
    await hass.async_block_till_done()
    assert me.runtime_data.active_side.client.refresh_token == "r2-me"


async def test_login_renews_without_saved_password(hass, fake):
    (me,) = await setup(hass, "me", vac=False, login=False)
    await reconfigure(hass, me, email="me@x.y", password="pw-me", keep_password=False)
    await hass.async_block_till_done()
    login = me.data["app_login"]
    assert login["device_key"] == "dk-me-1" and "password" not in login
    await hass.config_entries.async_reload(me.entry_id)
    await hass.async_block_till_done()
    assert sw(hass) == "on" and fake.logins == 1


async def test_login_saved_before_device_keys_repairs_itself(hass, fake):
    (me,) = await setup(hass, "me", vac=False, password="pw-me", device_key=None)
    assert sw(hass) == "on" and fake.logins == 1
    for _ in range(2):
        await hass.config_entries.async_reload(me.entry_id)
        await hass.async_block_till_done()
    assert sw(hass) == "on" and fake.logins == 1
    assert me.runtime_data.active_side.client.device_key == "dk-me-1"


async def test_new_sign_in_replaces_its_old_device(hass, fake):
    fake.refresh_ok = False
    await setup(hass, "me", vac=False, password="pw-me")
    assert sw(hass) == "on"
    assert fake.devices == {"dk-me-1": "me", "dk-jo": "jo"}


async def test_unregistered_device_does_not_break_sign_in(hass, fake):
    fake.confirm_ok = False
    (me,) = await setup(hass, "me", vac=False, password="pw-me", device_key=None)
    assert sw(hass) == "on"
    assert me.runtime_data.active_side.client.device_key is None


@pytest.mark.parametrize("asdict", [False, True])
async def test_vacation_both_sides(hass, fake, asdict):
    fake.asdict = asdict
    fake.delay = 0.01
    hass.states.async_set(VAC, "off")
    await setup(hass, "me", "jo")
    await vac(hass, "on")
    assert (
        fake.active == {"A": None, "B": None}
        and sw(hass) == sw(hass, "jo") == "off"
        and (len(fake.puts) == 2)
    )
    await vac(hass, "off")
    assert (
        fake.active == {"A": "me", "B": "jo"}
        and sw(hass) == sw(hass, "jo") == "on"
        and (len(fake.puts) == 4)
    )


async def test_only_active_side_restored(hass, fake):
    fake.active["B"] = None
    hass.states.async_set(VAC, "off")
    await setup(hass, "me", "jo")
    await vac(hass, "on")
    await vac(hass, "off")
    assert fake.active == {"A": "me", "B": None}


async def test_installed_during_vacation_already_off(hass, fake):
    fake.active = {"A": None, "B": None}
    hass.states.async_set(VAC, "on")
    await setup(hass, "me", "jo")
    assert fake.puts == []
    await vac(hass, "off")
    assert fake.puts == []


async def test_unavailable_ignored_and_repeat(hass, fake):
    hass.states.async_set(VAC, "on")
    await setup(hass, "me")
    assert fake.active["A"] is None and len(fake.puts) == 1
    for s in ("unavailable", "unknown", "on"):
        await vac(hass, s)
    assert len(fake.puts) == 1
    await vac(hass, "off")
    assert fake.active["A"] == "me"


async def test_restart_remembers(hass, fake):
    hass.states.async_set(VAC, "off")
    (e,) = await setup(hass, "me")
    await vac(hass, "on")
    assert fake.active["A"] is None
    assert await hass.config_entries.async_unload(e.entry_id)
    hass.states.async_set(VAC, "off")
    assert await hass.config_entries.async_setup(e.entry_id)
    await hass.async_block_till_done()
    assert fake.active["A"] == "me"


async def test_lost_answer_still_restores(hass, fake, freezer):
    hass.states.async_set(VAC, "off")
    await setup(hass, "me")
    fake.put_mode = "lost"
    await vac(hass, "on")
    assert fake.active["A"] is None and sw(hass) == "unavailable"
    await poll(hass, freezer)
    assert sw(hass) == "off" and len(fake.puts) == 1
    await vac(hass, "off")
    assert fake.active["A"] == "me"


async def test_failure_retries_notifies_clears(hass, fake, freezer):
    hass.states.async_set(VAC, "off")
    await setup(hass, "me")
    fake.put_mode = "error"
    await vac(hass, "on")
    assert len(fake.puts) == 1
    assert not notes(hass)
    await poll(hass, freezer)
    await poll(hass, freezer)
    assert len(fake.puts) == 3 and notes(hass) == [f"{DOMAIN}_e_me_active_side"]
    fake.put_mode = "ok"
    await poll(hass, freezer)
    assert fake.active["A"] is None and (not notes(hass))
    n = len(fake.puts)
    await poll(hass, freezer)
    assert len(fake.puts) == n


async def test_ignored_put_is_not_success(hass, fake):
    hass.states.async_set(VAC, "off")
    await setup(hass, "me")
    fake.put_mode = "ignored"
    await vac(hass, "on")
    assert sw(hass) == "unavailable"


async def test_vacation_cancelled_before_it_applied(hass, fake, freezer):
    hass.states.async_set(VAC, "off")
    await setup(hass, "me")
    fake.down = True
    await vac(hass, "on")
    await vac(hass, "off")
    fake.down = False
    await poll(hass, freezer)
    assert fake.active["A"] == "me" and fake.puts == []


async def test_quick_return_and_leave_keeps_resume(hass, fake):
    hass.states.async_set(VAC, "off")
    await setup(hass, "me")
    await vac(hass, "on")
    fake.down = True
    await vac(hass, "off")
    await vac(hass, "on")
    fake.down = False
    await vac(hass, "off")
    assert fake.active["A"] == "me"


async def test_manual_switch(hass, fake):
    await setup(hass, "me", vac=False)
    call = lambda s: hass.services.async_call(
        "switch", s, {"entity_id": "switch.dock_pro_me_active_side"}, blocking=True
    )
    await call("turn_off")
    assert fake.active == {"A": None, "B": "jo"} and sw(hass) == "off"
    await call("turn_on")
    assert fake.active == {"A": "me", "B": "jo"}
    n = len(fake.puts)
    await call("turn_on")
    assert len(fake.puts) == n
    fake.active["A"] = "guest"
    with pytest.raises(HomeAssistantError, match="(?i)someone else"):
        await call("turn_on")
    assert len(fake.puts) == n


async def test_expired_sign_in_asks_for_app_password(hass, fake, freezer, caplog):
    (me,) = await setup(hass, "me", vac=False)
    fake.valid.clear()
    await poll(hass, freezer)
    assert sw(hass) == "on"
    fake.valid.clear()
    fake.refresh_ok = False
    await poll(hass, freezer)
    (f,) = hass.config_entries.flow.async_progress()
    assert f["context"]["source"] == "reauth" and f["step_id"] == "app_reauth"
    assert hass.states.get("climate.dock_pro_me").state != "unavailable"
    configure = hass.config_entries.flow.async_configure
    r = await configure(f["flow_id"], {"password": "nope", "keep_password": False})
    assert r["errors"] == {"base": "invalid_app_login"}
    r = await configure(f["flow_id"], {"password": "pw-me", "keep_password": False})
    assert r["reason"] == "reauth_successful"
    await hass.async_block_till_done()
    assert (
        "password" not in me.data["app_login"]
        and me.data["api_token"] == "t"
        and (sw(hass) == "on")
    )
    for secret in ("pw-me", "r-me", *fake.valid):
        assert secret not in caplog.text


async def test_kept_password_signs_in_alone(hass, fake, freezer):
    await setup(hass, "me", vac=False, password="pw-me")
    fake.valid.clear()
    fake.refresh_ok = False
    await poll(hass, freezer)
    assert (
        fake.logins == 1
        and sw(hass) == "on"
        and (not hass.config_entries.flow.async_progress())
    )


async def test_other_sign_in_error_is_not_reauth(hass, fake, freezer):
    await setup(hass, "me", vac=False)
    fake.valid.clear()
    fake.refresh_ok, fake.refresh_kind = (False, "TooManyRequestsException")
    await poll(hass, freezer)
    assert sw(hass) == "unavailable" and (not hass.config_entries.flow.async_progress())


async def test_vacation_chosen_in_options_and_entry_removed(hass, fake, hass_storage):
    hass.states.async_set(VAC, "off")
    (me,) = await setup(hass, "me", vac=False)
    r = await hass.config_entries.options.async_init(me.entry_id)
    await hass.config_entries.options.async_configure(
        r["flow_id"], {"scan_interval": 30, "vacation_entity": VAC}
    )
    await hass.async_block_till_done()
    await vac(hass, "on")
    key = f"{DOMAIN}.e_me.active_side"
    assert fake.active["A"] is None and key in hass_storage
    await hass.config_entries.async_remove(me.entry_id)
    await hass.async_block_till_done()
    assert key not in hass_storage
