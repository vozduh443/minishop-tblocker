from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import text
from bot.plugins.spec import PluginContext


def normalize_domain(raw: str) -> str:
    value = raw.strip().lower()
    if not value:
        return ""
    if "://" in value:
        parsed = urlparse(value)
        value = parsed.netloc or parsed.path
    value = value.split("/", 1)[0].split(":", 1)[0].strip()
    return value


@dataclass
class TBlockerSettings:
    enabled: bool = True
    allowed_domain: str = ""
    webhook_secret: str = ""
    secret_header: str = "X-Webhook-Secret"
    remnawave_url: str = ""
    remnawave_token: str = ""
    first_ban_hours: int = 24
    second_ban_hours: int = 72
    escalation_cooldown_seconds: int = 300
    unban_poll_seconds: int = 60
    notify_user: bool = True
    admin_notify_chat_id: str = ""

    def effective_panel_url(self, core_settings: Any) -> str:
        url = (
            self.remnawave_url.strip()
            or getattr(core_settings, "REMNAWAVE_API_URL", None)
            or getattr(core_settings, "PANEL_URL", None)
            or getattr(core_settings, "REMNAWAVE_URL", None)
            or ""
        )
        return str(url).rstrip("/")

    def effective_panel_token(self, core_settings: Any) -> str:
        token = (
            self.remnawave_token.strip()
            or getattr(core_settings, "REMNAWAVE_API_TOKEN", None)
            or getattr(core_settings, "PANEL_TOKEN", None)
            or getattr(core_settings, "REMNAWAVE_TOKEN", None)
            or ""
        )
        return str(token).strip()

    def to_admin_dict(self, core_settings: Any) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "allowed_domain": self.allowed_domain,
            "webhook_secret": self.webhook_secret,
            "secret_header": self.secret_header,
            "remnawave_url": self.remnawave_url,
            "has_remnawave_token": bool(self.remnawave_token),
            "core_panel_detected": bool(
                self.effective_panel_url(core_settings)
                and self.effective_panel_token(core_settings)
            ),
            "first_ban_hours": self.first_ban_hours,
            "second_ban_hours": self.second_ban_hours,
            "escalation_cooldown_seconds": self.escalation_cooldown_seconds,
            "unban_poll_seconds": self.unban_poll_seconds,
            "notify_user": self.notify_user,
            "admin_notify_chat_id": self.admin_notify_chat_id,
        }


class SettingsStore:
    def __init__(self, ctx: PluginContext) -> None:
        self._ctx = ctx

    async def load(self) -> TBlockerSettings:
        async with self._ctx.session_factory() as session:
            row = (
                await session.execute(
                    text(
                        """
                        SELECT enabled, allowed_domain, webhook_secret, secret_header,
                               remnawave_url, remnawave_token, first_ban_hours,
                               second_ban_hours, escalation_cooldown_seconds,
                               unban_poll_seconds, notify_user, admin_notify_chat_id
                        FROM ext_tblocker_settings
                        WHERE id = 1
                        """
                    )
                )
            ).mappings().first()

        if not row:
            return TBlockerSettings()

        return TBlockerSettings(
            enabled=bool(row["enabled"]),
            allowed_domain=normalize_domain(row["allowed_domain"] or ""),
            webhook_secret=(row["webhook_secret"] or "").strip(),
            secret_header=(row["secret_header"] or "X-Webhook-Secret").strip(),
            remnawave_url=(row["remnawave_url"] or "").strip().rstrip("/"),
            remnawave_token=(row["remnawave_token"] or "").strip(),
            first_ban_hours=max(1, int(row["first_ban_hours"] or 24)),
            second_ban_hours=max(1, int(row["second_ban_hours"] or 72)),
            escalation_cooldown_seconds=max(0, int(row["escalation_cooldown_seconds"] or 0)),
            unban_poll_seconds=max(10, int(row["unban_poll_seconds"] or 60)),
            notify_user=bool(row["notify_user"]),
            admin_notify_chat_id=(row["admin_notify_chat_id"] or "").strip(),
        )

    async def save(self, data: dict[str, Any]) -> TBlockerSettings:
        current = await self.load()

        enabled = bool(data.get("enabled", current.enabled))
        allowed_domain = normalize_domain(str(data.get("allowed_domain", current.allowed_domain)))
        webhook_secret = str(data.get("webhook_secret", current.webhook_secret)).strip()
        secret_header = (
            str(data.get("secret_header", current.secret_header)).strip()
            or "X-Webhook-Secret"
        )
        remnawave_url = str(data.get("remnawave_url", current.remnawave_url)).strip().rstrip("/")

        clear_token = bool(data.get("clear_remnawave_token", False))
        new_token = str(data.get("remnawave_token", "")).strip()
        if clear_token:
            remnawave_token = ""
        elif new_token:
            remnawave_token = new_token
        else:
            remnawave_token = current.remnawave_token

        first_ban_hours = max(1, min(8760, int(data.get("first_ban_hours", current.first_ban_hours))))
        second_ban_hours = max(1, min(8760, int(data.get("second_ban_hours", current.second_ban_hours))))
        cooldown = max(
            0,
            min(86400, int(data.get("escalation_cooldown_seconds", current.escalation_cooldown_seconds))),
        )
        unban_poll_seconds = max(
            10,
            min(3600, int(data.get("unban_poll_seconds", current.unban_poll_seconds))),
        )
        notify_user = bool(data.get("notify_user", current.notify_user))
        admin_notify_chat_id = str(
            data.get("admin_notify_chat_id", current.admin_notify_chat_id)
        ).strip()

        async with self._ctx.session_factory() as session:
            await session.execute(
                text(
                    """
                    INSERT INTO ext_tblocker_settings (
                        id, enabled, allowed_domain, webhook_secret, secret_header,
                        remnawave_url, remnawave_token, first_ban_hours, second_ban_hours,
                        escalation_cooldown_seconds, unban_poll_seconds, notify_user,
                        admin_notify_chat_id, updated_at
                    )
                    VALUES (
                        1, :enabled, :domain, :secret, :header,
                        :url, :token, :h1, :h2,
                        :cooldown, :poll, :notify_user,
                        :admin_chat, NOW()
                    )
                    ON CONFLICT (id) DO UPDATE SET
                        enabled = EXCLUDED.enabled,
                        allowed_domain = EXCLUDED.allowed_domain,
                        webhook_secret = EXCLUDED.webhook_secret,
                        secret_header = EXCLUDED.secret_header,
                        remnawave_url = EXCLUDED.remnawave_url,
                        remnawave_token = EXCLUDED.remnawave_token,
                        first_ban_hours = EXCLUDED.first_ban_hours,
                        second_ban_hours = EXCLUDED.second_ban_hours,
                        escalation_cooldown_seconds = EXCLUDED.escalation_cooldown_seconds,
                        unban_poll_seconds = EXCLUDED.unban_poll_seconds,
                        notify_user = EXCLUDED.notify_user,
                        admin_notify_chat_id = EXCLUDED.admin_notify_chat_id,
                        updated_at = NOW()
                    """
                ),
                {
                    "enabled": enabled,
                    "domain": allowed_domain,
                    "secret": webhook_secret,
                    "header": secret_header,
                    "url": remnawave_url,
                    "token": remnawave_token,
                    "h1": first_ban_hours,
                    "h2": second_ban_hours,
                    "cooldown": cooldown,
                    "poll": unban_poll_seconds,
                    "notify_user": notify_user,
                    "admin_chat": admin_notify_chat_id,
                },
            )
            await session.commit()

        return await self.load()
