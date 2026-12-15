from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from urllib.parse import quote

import aiohttp

logger = logging.getLogger("minishop.plugins.tblocker.panel")

RETRYABLE_STATUSES = {429, 500, 502, 503, 504}


@dataclass(frozen=True)
class PanelUser:
    uuid: str
    username: str
    status: str | None = None
    telegram_id: int | None = None


class PanelAdapterError(RuntimeError):
    pass


class RemnawavePanelAdapter:
    def __init__(self) -> None:
        self._session: aiohttp.ClientSession | None = None

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(limit=20, ttl_dns_cache=300)
            timeout = aiohttp.ClientTimeout(total=15, connect=5)
            self._session = aiohttp.ClientSession(connector=connector, timeout=timeout)
        return self._session

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
            self._session = None

    @staticmethod
    def _headers(token: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def _request_json(
        self,
        method: str,
        url: str,
        token: str,
        *,
        allow_404: bool = False,
        attempts: int = 3,
    ) -> dict | None:
        session = self._get_session()
        last_exc: Exception | None = None

        for attempt in range(1, attempts + 1):
            try:
                async with session.request(method, url, headers=self._headers(token)) as resp:
                    if allow_404 and resp.status == 404:
                        return None
                    if resp.status in RETRYABLE_STATUSES and attempt < attempts:
                        body = await resp.text()
                        logger.warning(
                            "Remnawave %s %s returned %s (attempt %d/%d): %s",
                            method, url, resp.status, attempt, attempts, body[:200],
                        )
                        await asyncio.sleep(0.5 * attempt)
                        continue
                    if resp.status >= 400:
                        body = await resp.text()
                        raise PanelAdapterError(
                            f"Remnawave HTTP {resp.status} on {method} {url}: {body[:300]}"
                        )
                    if resp.content_length == 0:
                        return {}
                    return await resp.json(content_type=None)
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_exc = exc
                if attempt < attempts:
                    logger.warning(
                        "Remnawave network error on %s %s (attempt %d/%d): %s",
                        method, url, attempt, attempts, exc,
                    )
                    await asyncio.sleep(0.5 * attempt)
                    continue
                raise PanelAdapterError(f"Remnawave network error: {exc}") from exc

        raise PanelAdapterError(f"Remnawave request failed: {last_exc}")

    async def get_user_by_username(
        self, base_url: str, token: str, username: str
    ) -> PanelUser | None:
        if not base_url or not token:
            raise PanelAdapterError("Remnawave panel URL or API token is not configured")

        encoded = quote(username, safe="")
        url = f"{base_url}/api/users/by-username/{encoded}"
        data = await self._request_json("GET", url, token, allow_404=True)
        if not data:
            return None

        payload = data.get("response", data)
        if not isinstance(payload, dict) or not payload.get("uuid"):
            return None

        raw_tg = payload.get("telegramId")
        telegram_id: int | None = None
        if raw_tg is not None and str(raw_tg).lstrip("-").isdigit():
            telegram_id = int(raw_tg)

        return PanelUser(
            uuid=str(payload["uuid"]),
            username=str(payload.get("username") or username),
            status=payload.get("status"),
            telegram_id=telegram_id,
        )

    async def disable_user(self, base_url: str, token: str, user_uuid: str) -> None:
        if not base_url or not token:
            raise PanelAdapterError("Remnawave panel URL or API token is not configured")
        url = f"{base_url}/api/users/{quote(user_uuid, safe='')}/actions/disable"
        await self._request_json("POST", url, token)

    async def enable_user(self, base_url: str, token: str, user_uuid: str) -> None:
        if not base_url or not token:
            raise PanelAdapterError("Remnawave panel URL or API token is not configured")
        url = f"{base_url}/api/users/{quote(user_uuid, safe='')}/actions/enable"
        await self._request_json("POST", url, token)
