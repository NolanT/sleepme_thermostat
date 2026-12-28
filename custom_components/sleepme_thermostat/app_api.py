"""The Chilipad app's own API: sign-in, and who is active on each side of a bed.

The public developer API has no equivalent, and developer tokens are refused
here, so this needs an app login. It is undocumented, so SleepMe can change it.
Nothing here logs a password, token or user ID.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import aiohttp

_LOGGER = logging.getLogger(__name__)

API = "https://api.app.sleep.me/app"
LOGIN_PAGE = "https://sleep.me/login"
COGNITO = "https://cognito-idp.us-east-1.amazonaws.com/"
POOL = "5x8BsXgK1"
TIMEOUT = aiohttp.ClientTimeout(total=20)
N_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
N, G = int(N_HEX, 16), 2

BAD_LOGIN = {
    "NotAuthorizedException",
    "UserNotFoundException",
    "UserNotConfirmedException",
    "PasswordResetRequiredException",
}


class AppError(Exception):
    """SleepMe could not be reached or answered unexpectedly."""


class AppAuthError(AppError):
    """The login was refused, or has expired."""


def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _pad(num: int) -> bytes:
    text = f"{num:x}"
    if len(text) % 2:
        text = "0" + text
    if int(text[0], 16) >= 8:
        text = "00" + text
    return bytes.fromhex(text)


K = int.from_bytes(_sha(_pad(N) + _pad(G)), "big")


def srp_start() -> tuple[int, int]:
    """Return a fresh private value and the public value to send."""
    private = secrets.randbits(1024)
    return private, pow(G, private, N)


def srp_signature(
    private: int, public: int, challenge: dict[str, str], password: str, stamp: str
) -> str:
    """Prove the password without sending it."""
    server, salt = int(challenge["SRP_B"], 16), int(challenge["SALT"], 16)
    user_id, block = challenge["USER_ID_FOR_SRP"], challenge["SECRET_BLOCK"]
    if server % N == 0:
        raise AppError("invalid sign-in challenge")
    u = int.from_bytes(_sha(_pad(public) + _pad(server)), "big")
    x = int.from_bytes(
        _sha(_pad(salt) + _sha(f"{POOL}{user_id}:{password}".encode())), "big"
    )
    shared = pow((server - K * pow(G, x, N)) % N, private + u * x, N)
    prk = hmac.new(_pad(u), _pad(shared), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    message = (
        POOL.encode() + user_id.encode() + base64.b64decode(block) + stamp.encode()
    )
    return base64.b64encode(hmac.new(key, message, hashlib.sha256).digest()).decode()


def device_verifier(group_key: str, key: str) -> dict[str, str]:
    """Return what registers this sign-in as a device. Its password is not kept."""
    secret = base64.b64encode(secrets.token_bytes(40)).decode()
    salt = secrets.randbits(128)
    x = int.from_bytes(
        _sha(_pad(salt) + _sha(f"{group_key}{key}:{secret}".encode())), "big"
    )
    return {
        "Salt": base64.b64encode(_pad(salt)).decode(),
        "PasswordVerifier": base64.b64encode(_pad(pow(G, x, N))).decode(),
    }


def _stamp() -> str:
    now = datetime.now(UTC)
    day = "Mon Tue Wed Thu Fri Sat Sun".split()[now.weekday()]
    month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[now.month - 1]
    return f"{day} {month} {now.day} {now:%H:%M:%S} UTC {now.year}"


def user_id_from_token(token: str) -> str:
    """Read the user's own ID from their access token."""
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))[
            "sub"
        ]
    except (IndexError, KeyError, ValueError) as err:
        raise AppError("unexpected sign-in token") from err


def normalize(value: str) -> str:
    """Compare serials and MACs regardless of case and separators."""
    return re.sub(r"[^0-9a-z]", "", str(value).lower())


@dataclass(frozen=True)
class Bed:
    """The parts of a bed that matter here."""

    id: str
    name: str
    # Side ("A" or "B") to the user ID active there, or None.
    active: dict[str, str | None]
    # Side to its pad names, for display.
    pads: dict[str, str]
    # Side to the normalized IDs, serials and MACs of the devices on it.
    devices: dict[str, frozenset[str]]

    @classmethod
    def parse(cls, raw: dict[str, Any]) -> Bed:
        """Read a bed, refusing anything unexpected so it is never sent back wrong."""
        active: dict[str, str | None] = {}
        pads: dict[str, str] = {}
        devices: dict[str, frozenset[str]] = {}
        try:
            sides = ("A", "B") if raw["type"] == "double" else ()
            for side in sides:
                data = raw[f"side_{side.lower()}"]
                who = data["claimed_user"]
                if isinstance(who, dict):
                    who = who["id"]
                if who is not None and not isinstance(who, str):
                    raise TypeError
                active[side] = who or None
                spaces = data.get("spaces") or []
                pads[side] = ", ".join(space["name"] for space in spaces)
                devices[side] = frozenset(
                    normalize(device[key])
                    for space in spaces
                    for device in space.get("devices") or []
                    for key in ("id", "serial_no", "mac_address")
                    if device.get(key)
                )
            return cls(raw["id"], raw.get("name") or "Bed", active, pads, devices)
        except (AttributeError, KeyError, TypeError) as err:
            raise AppError("unexpected bed data") from err


class SleepMeAppClient:
    """One person's session with the app API."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        client_id: str | None = None,
        refresh_token: str | None = None,
        email: str | None = None,
        password: str | None = None,
        device_key: str | None = None,
    ) -> None:
        """Set up the client. The password is optional once there is a refresh token."""
        self._session = session
        self.client_id = client_id
        self.refresh_token = refresh_token
        self.device_key = device_key
        self._email = email
        self._password = password
        self._access: str | None = None
        self._expires = 0.0
        self._auth_lock = asyncio.Lock()

    async def _request(self, method: str, url: str, **kwargs: Any) -> tuple[int, bytes]:
        try:
            async with self._session.request(
                method, url, timeout=TIMEOUT, allow_redirects=False, **kwargs
            ) as resp:
                return resp.status, await resp.read()
        except (aiohttp.ClientError, TimeoutError) as err:
            raise AppError(f"no answer from SleepMe ({type(err).__name__})") from None

    async def _cognito(self, action: str, body: dict[str, Any]) -> dict[str, Any]:
        status, raw = await self._request(
            "POST",
            COGNITO,
            data=json.dumps(body),
            headers={
                "Content-Type": "application/x-amz-json-1.1",
                "X-Amz-Target": f"AWSCognitoIdentityProviderService.{action}",
            },
        )
        try:
            data = json.loads(raw)
        except ValueError:
            data = {}
        if status == 200:
            return data
        kind = str(data.get("__type", status)).rsplit("#", 1)[-1]
        if kind in BAD_LOGIN:
            raise AppAuthError(kind)
        raise AppError(f"sign-in failed ({kind})")

    async def sign_in(self) -> str:
        """Sign in with the password and return the user's ID."""
        async with self._auth_lock:
            await self._sign_in()
        assert self._access
        return user_id_from_token(self._access)

    async def _sign_in(self) -> None:
        if not self._email or not self._password:
            raise AppAuthError("sign-in expired")
        status, page = await self._request("GET", LOGIN_PAGE)
        found = re.search(rb'AWS_COGNITO_CLIENT_ID:"([^"]+)"', page)
        if found:
            self.client_id = found.group(1).decode()
        elif not self.client_id:
            raise AppError(f"sign-in page changed ({status})")
        loop = asyncio.get_running_loop()
        private, public = await loop.run_in_executor(None, srp_start)
        first = await self._cognito(
            "InitiateAuth",
            {
                "AuthFlow": "USER_SRP_AUTH",
                "ClientId": self.client_id,
                "AuthParameters": {"USERNAME": self._email, "SRP_A": f"{public:x}"},
            },
        )
        if first.get("ChallengeName") != "PASSWORD_VERIFIER":
            raise AppError("the account wants an extra sign-in step")
        challenge, stamp = first["ChallengeParameters"], _stamp()
        signature = await loop.run_in_executor(
            None, srp_signature, private, public, challenge, self._password, stamp
        )
        second = await self._cognito(
            "RespondToAuthChallenge",
            {
                "ClientId": self.client_id,
                "ChallengeName": "PASSWORD_VERIFIER",
                "ChallengeResponses": {
                    "USERNAME": challenge["USER_ID_FOR_SRP"],
                    "PASSWORD_CLAIM_SECRET_BLOCK": challenge["SECRET_BLOCK"],
                    "PASSWORD_CLAIM_SIGNATURE": signature,
                    "TIMESTAMP": stamp,
                },
            },
        )
        self._keep(second)
        await self._register_device(second["AuthenticationResult"])

    async def _register_device(self, result: dict[str, Any]) -> None:
        """Register this sign-in as a device. SleepMe renews no sign-in without one."""
        old, self.device_key = self.device_key, None
        device = result.get("NewDeviceMetadata")
        if not device:
            return
        try:
            key = device["DeviceKey"]
            verifier = await asyncio.get_running_loop().run_in_executor(
                None, device_verifier, device["DeviceGroupKey"], key
            )
            await self._cognito(
                "ConfirmDevice",
                {
                    "AccessToken": self._access,
                    "DeviceKey": key,
                    "DeviceName": "Home Assistant",
                    "DeviceSecretVerifierConfig": verifier,
                },
            )
            self.device_key = key
            if old:
                # This sign-in replaces the old one, so don't leave its device behind.
                await self._cognito(
                    "ForgetDevice", {"AccessToken": self._access, "DeviceKey": old}
                )
        except (AppError, KeyError) as err:
            # The sign-in itself worked, and lasts until it needs renewing.
            _LOGGER.debug("Could not update the SleepMe device list: %r", err)

    def _keep(self, answer: dict[str, Any]) -> None:
        result = answer.get("AuthenticationResult")
        if not result or "AccessToken" not in result:
            raise AppError("the account wants an extra sign-in step")
        self._access = result["AccessToken"]
        self._expires = time.monotonic() + result.get("ExpiresIn", 3600) - 120
        self.refresh_token = result.get("RefreshToken") or self.refresh_token

    async def _token(self, stale: str | None = None) -> str:
        async with self._auth_lock:
            if (
                self._access
                and self._access != stale
                and time.monotonic() < self._expires
            ):
                return self._access
            try:
                if not (self.refresh_token and self.client_id and self.device_key):
                    raise AppAuthError("no saved sign-in")
                self._keep(
                    await self._cognito(
                        "InitiateAuth",
                        {
                            "AuthFlow": "REFRESH_TOKEN_AUTH",
                            "ClientId": self.client_id,
                            "AuthParameters": {
                                "REFRESH_TOKEN": self.refresh_token,
                                "DEVICE_KEY": self.device_key,
                            },
                        },
                    )
                )
            except AppAuthError:
                await self._sign_in()
            assert self._access
            return self._access

    async def _api(self, method: str, path: str, body: Any = None) -> Any:
        stale = None
        for _ in range(2):
            token = await self._token(stale)
            headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            kwargs: dict[str, Any] = {"headers": headers}
            if body is not None:
                headers["Content-Type"] = "application/json"
                kwargs["data"] = json.dumps(body)
            status, raw = await self._request(method, API + path, **kwargs)
            if status != 401:
                break
            stale = token
        if status in (401, 403):
            raise AppAuthError(f"SleepMe refused the sign-in ({status})")
        if not 200 <= status < 300:
            raise AppError(f"SleepMe answered {status}")
        if method != "GET":
            return None
        try:
            return json.loads(raw)
        except ValueError as err:
            raise AppError("unreadable answer") from err

    async def beds(self) -> list[Bed]:
        """Return the two-sided beds on this account."""
        raw = await self._api("GET", "/beds")
        if not isinstance(raw, list):
            raise AppError("unexpected bed data")
        return [bed for bed in map(Bed.parse, raw) if bed.active]

    async def bed(self, bed_id: str) -> Bed:
        """Return one bed."""
        for bed in await self.beds():
            if bed.id == bed_id:
                return bed
        raise AppError("the bed is no longer on this account")

    async def set_active(self, bed: Bed, side: str, who: str | None) -> None:
        """Set who is active on one side, sending the other side back unchanged."""
        claims = {**bed.active, side: who}
        await self._api("PUT", f"/beds/{quote(bed.id, safe='')}/claims", claims)
