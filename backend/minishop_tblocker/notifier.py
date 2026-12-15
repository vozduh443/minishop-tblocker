from __future__ import annotations

import html
import logging
from datetime import datetime, timezone

from bot.plugins.spec import PluginContext

from .settings_store import TBlockerSettings

logger = logging.getLogger("minishop.plugins.tblocker.notifier")


def _fmt_dt(dt: datetime | None) -> str:
    if dt is None:
        return "бессрочно"
    return dt.astimezone(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")


class TBlockerNotifier:
    def __init__(self, ctx: PluginContext) -> None:
        self._ctx = ctx

    async def _send(self, chat_id: int | str, text: str) -> None:
        bot = getattr(self._ctx, "bot", None)
        if bot is None:
            return
        try:
            await bot.send_message(chat_id=chat_id, text=text, parse_mode="HTML")
        except Exception as exc:
            logger.warning("Failed to send Telegram message to %s: %s", chat_id, exc)

    async def notify_banned(
        self,
        cfg: TBlockerSettings,
        *,
        username: str,
        telegram_id: int | None,
        violations_count: int,
        is_permanent: bool,
        unblock_at: datetime | None,
        server: str,
        ip: str,
    ) -> None:
        if cfg.notify_user and telegram_id:
            if is_permanent:
                user_text = (
                    "⛔ <b>Подписка заблокирована бессрочно</b>\n\n"
                    f"Зафиксировано повторное нарушение правил (торрент-трафик, нарушение №{violations_count}).\n"
                    "Для уточнения обратитесь в поддержку."
                )
            else:
                user_text = (
                    "⚠️ <b>Подписка временно ограничена</b>\n\n"
                    f"Зафиксирован торрент-трафик (нарушение №{violations_count}).\n"
                    f"Доступ восстановится автоматически: <b>{_fmt_dt(unblock_at)}</b>.\n\n"
                    "Пожалуйста, отключите торрент-клиенты при использовании VPN."
                )
            await self._send(telegram_id, user_text)

        if cfg.admin_notify_chat_id:
            sanction = "бессрочно" if is_permanent else f"до {_fmt_dt(unblock_at)}"
            admin_text = (
                "🚫 <b>Torrent Blocker: бан</b>\n"
                f"Пользователь: <code>{html.escape(username)}</code>\n"
                f"Нарушение: <b>#{violations_count}</b> ({sanction})\n"
                f"Сервер: <code>{html.escape(server)}</code>\n"
                f"IP: <code>{html.escape(ip)}</code>"
            )
            await self._send(cfg.admin_notify_chat_id, admin_text)

    async def notify_unbanned(
        self,
        cfg: TBlockerSettings,
        *,
        username: str,
        telegram_id: int | None,
        manual: bool = False,
    ) -> None:
        if cfg.notify_user and telegram_id:
            user_text = (
                "✅ <b>Доступ к подписке восстановлен</b>\n\n"
                "Ограничение снято. Пожалуйста, не используйте торрент-трафик через VPN, "
                "чтобы избежать более длительной или бессрочной блокировки."
            )
            await self._send(telegram_id, user_text)

        if cfg.admin_notify_chat_id:
            reason = "ручной разбан админом" if manual else "истёк срок санкции"
            admin_text = (
                "✅ <b>Torrent Blocker: разбан</b>\n"
                f"Пользователь: <code>{html.escape(username)}</code>\n"
                f"Причина: {reason}"
            )
            await self._send(cfg.admin_notify_chat_id, admin_text)
