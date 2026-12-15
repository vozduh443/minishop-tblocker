from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import text
from bot.plugins.spec import PluginContext

from .notifier import TBlockerNotifier
from .panel_adapter import PanelAdapterError, RemnawavePanelAdapter
from .settings_store import TBlockerSettings

logger = logging.getLogger("minishop.plugins.tblocker.service")

VALID_ACTIONS = {"block", "blocked"}


def compute_event_hash(
    username: str, ip: str, server: str, action: str, timestamp: str
) -> str:
    raw = f"{username}|{ip}|{server}|{action}|{timestamp}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def calculate_sanction(
    violations_count: int, now: datetime, cfg: TBlockerSettings
) -> tuple[bool, datetime | None, str]:
    if violations_count <= 1:
        return False, now + timedelta(hours=cfg.first_ban_hours), f"{cfg.first_ban_hours}h"
    if violations_count == 2:
        return False, now + timedelta(hours=cfg.second_ban_hours), f"{cfg.second_ban_hours}h"
    return True, None, "permanent"


class TBlockerService:
    def __init__(
        self,
        ctx: PluginContext,
        panel: RemnawavePanelAdapter,
        notifier: TBlockerNotifier,
        plugin_name: str,
    ) -> None:
        self._ctx = ctx
        self._panel = panel
        self._notifier = notifier
        self._plugin_name = plugin_name

    def _is_active_generation(self) -> bool:
        checker = getattr(self._ctx, "is_current_generation", None)
        if callable(checker):
            try:
                return bool(checker())
            except Exception:
                return True
        return True

    async def _resolve_internal_user_id(self, session, telegram_id: int | None) -> int | None:
        if not telegram_id:
            return None
        try:
            row = (
                await session.execute(
                    text("SELECT id FROM users WHERE telegram_id = :tg_id LIMIT 1"),
                    {"tg_id": telegram_id},
                )
            ).first()
            return int(row[0]) if row else None
        except Exception:
            # Best-effort lookup: если схема Core изменилась, не ломаем транзакцию
            return None

    async def _emit_audit(
        self,
        event_name: str,
        payload: dict[str, Any],
        content: str,
        internal_user_id: int | None,
    ) -> None:
        if internal_user_id is not None:
            payload = {**payload, "user_id": internal_user_id}
        try:
            await self._ctx.emit_event(
                self._plugin_name,
                event_name,
                payload,
                content=content[:1000],
            )
        except Exception as exc:
            logger.warning("emit_event(%s) failed: %s", event_name, exc)

    async def handle_violation(
        self, payload: dict[str, Any], cfg: TBlockerSettings
    ) -> dict[str, Any]:
        username = str(payload.get("username", "")).strip()
        ip = str(payload.get("ip", "")).strip()
        server = str(payload.get("server", "")).strip()
        action = str(payload.get("action", "")).strip().lower()
        timestamp = str(payload.get("timestamp", "")).strip()

        if not username or not ip or not server or not timestamp:
            return {"ok": False, "status": "ignored", "reason": "missing_required_fields"}

        if action not in VALID_ACTIONS:
            return {"ok": True, "status": "ignored", "reason": f"unsupported_action:{action}"}

        event_hash = compute_event_hash(username, ip, server, action, timestamp)
        now = datetime.now(timezone.utc)
        base_url = cfg.effective_panel_url(self._ctx.settings)
        token = cfg.effective_panel_token(self._ctx.settings)

        # 1. Предварительно ищем пользователя в Remnawave вне блокировки БД
        panel_user = None
        panel_lookup_error: str | None = None
        try:
            panel_user = await self._panel.get_user_by_username(base_url, token, username)
        except PanelAdapterError as exc:
            panel_lookup_error = str(exc)
            logger.error("Panel lookup failed for %s: %s", username, exc)

        # 2. Атомарная дедупликация + запись санкции
        async with self._ctx.session_factory() as session:
            inserted = (
                await session.execute(
                    text(
                        """
                        INSERT INTO ext_tblocker_events
                            (event_hash, username, ip, server, action, event_timestamp, outcome)
                        VALUES
                            (:hash, :username, :ip, :server, :action, :ts, 'processing')
                        ON CONFLICT (event_hash) DO NOTHING
                        RETURNING id
                        """
                    ),
                    {
                        "hash": event_hash,
                        "username": username,
                        "ip": ip,
                        "server": server,
                        "action": action,
                        "ts": timestamp,
                    },
                )
            ).scalar_one_or_none()

            if inserted is None:
                await session.commit()
                return {"ok": True, "status": "duplicate", "hash": event_hash}

            row = (
                await session.execute(
                    text(
                        """
                        SELECT panel_user_uuid, telegram_id, internal_user_id,
                               violations_count, is_blocked, is_permanent,
                               unblock_at, last_violation_at, sync_state
                        FROM ext_tblocker_sanctions
                        WHERE username = :username
                        FOR UPDATE
                        """
                    ),
                    {"username": username},
                )
            ).mappings().first()

            panel_uuid = (
                panel_user.uuid
                if panel_user
                else (row["panel_user_uuid"] if row else None)
            )
            telegram_id = (
                panel_user.telegram_id
                if panel_user and panel_user.telegram_id
                else (row["telegram_id"] if row else None)
            )

            # Пользователь не найден в панели и раньше не встречался
            if not panel_uuid and panel_lookup_error is None:
                await session.execute(
                    text(
                        """
                        UPDATE ext_tblocker_events
                        SET outcome = 'user_not_found'
                        WHERE id = :id
                        """
                    ),
                    {"id": inserted},
                )
                await session.commit()
                return {"ok": True, "status": "user_not_found", "username": username}

            internal_user_id = row["internal_user_id"] if row else None
            if internal_user_id is None and telegram_id is not None:
                internal_user_id = await self._resolve_internal_user_id(session, telegram_id)

            # Проверяем cooldown (защита от залповых срабатываний за один торрент)
            in_cooldown = False
            if (
                row
                and row["is_blocked"]
                and row["last_violation_at"] is not None
                and cfg.escalation_cooldown_seconds > 0
            ):
                elapsed = (now - row["last_violation_at"]).total_seconds()
                if elapsed < cfg.escalation_cooldown_seconds:
                    in_cooldown = True

            if in_cooldown:
                await session.execute(
                    text(
                        """
                        UPDATE ext_tblocker_events
                        SET outcome = 'cooldown'
                        WHERE id = :id
                        """
                    ),
                    {"id": inserted},
                )
                await session.commit()
                return {
                    "ok": True,
                    "status": "cooldown",
                    "username": username,
                    "violations_count": row["violations_count"],
                }

            violations_count = (row["violations_count"] if row else 0) + 1
            is_permanent, unblock_at, sanction_label = calculate_sanction(
                violations_count, now, cfg
            )

            await session.execute(
                text(
                    """
                    INSERT INTO ext_tblocker_sanctions (
                        username, panel_user_uuid, telegram_id, internal_user_id,
                        violations_count, is_blocked, is_permanent,
                        sync_state, sync_error, blocked_at, unblock_at,
                        last_violation_at, last_ip, last_server, updated_at
                    )
                    VALUES (
                        :username, :uuid, :tg_id, :uid,
                        :count, TRUE, :perm,
                        'pending_block', :err, :now, :unblock_at,
                        :now, :ip, :server, :now
                    )
                    ON CONFLICT (username) DO UPDATE SET
                        panel_user_uuid = COALESCE(EXCLUDED.panel_user_uuid, ext_tblocker_sanctions.panel_user_uuid),
                        telegram_id = COALESCE(EXCLUDED.telegram_id, ext_tblocker_sanctions.telegram_id),
                        internal_user_id = COALESCE(EXCLUDED.internal_user_id, ext_tblocker_sanctions.internal_user_id),
                        violations_count = EXCLUDED.violations_count,
                        is_blocked = TRUE,
                        is_permanent = EXCLUDED.is_permanent,
                        sync_state = 'pending_block',
                        sync_error = EXCLUDED.sync_error,
                        blocked_at = EXCLUDED.blocked_at,
                        unblock_at = EXCLUDED.unblock_at,
                        last_violation_at = EXCLUDED.last_violation_at,
                        last_ip = EXCLUDED.last_ip,
                        last_server = EXCLUDED.last_server,
                        updated_at = EXCLUDED.updated_at
                    """
                ),
                {
                    "username": username,
                    "uuid": panel_uuid,
                    "tg_id": telegram_id,
                    "uid": internal_user_id,
                    "count": violations_count,
                    "perm": is_permanent,
                    "err": panel_lookup_error,
                    "now": now,
                    "unblock_at": unblock_at,
                    "ip": ip,
                    "server": server,
                },
            )

            await session.execute(
                text(
                    """
                    UPDATE ext_tblocker_events
                    SET outcome = 'pending_sync', sanction_applied = :sanction
                    WHERE id = :id
                    """
                ),
                {"id": inserted, "sanction": sanction_label},
            )
            await session.commit()

        # 3. Применяем блокировку в Remnawave (если панель недоступна — воркер добьёт ретраем)
        sync_state = "pending_block"
        if panel_uuid and self._is_active_generation():
            try:
                await self._panel.disable_user(base_url, token, panel_uuid)
                sync_state = "synced"
                async with self._ctx.session_factory() as session:
                    await session.execute(
                        text(
                            """
                            UPDATE ext_tblocker_sanctions
                            SET sync_state = 'synced', sync_error = NULL, updated_at = NOW()
                            WHERE username = :username AND sync_state = 'pending_block'
                            """
                        ),
                        {"username": username},
                    )
                    await session.execute(
                        text(
                            """
                            UPDATE ext_tblocker_events
                            SET outcome = 'blocked'
                            WHERE id = :id
                            """
                        ),
                        {"id": inserted},
                    )
                    await session.commit()
            except PanelAdapterError as exc:
                logger.error("Failed to disable %s immediately (will retry in worker): %s", username, exc)
                async with self._ctx.session_factory() as session:
                    await session.execute(
                        text(
                            """
                            UPDATE ext_tblocker_sanctions
                            SET sync_error = :err, updated_at = NOW()
                            WHERE username = :username
                            """
                        ),
                        {"username": username, "err": str(exc)[:500]},
                    )
                    await session.commit()

        # 4. Аудит и Telegram-уведомления (после commit)
        await self._emit_audit(
            "sanction.applied",
            {
                "username": username,
                "panel_user_uuid": panel_uuid or "",
                "violations_count": violations_count,
                "sanction": sanction_label,
                "ip": ip,
                "server": server,
                "unblock_at": unblock_at.isoformat() if unblock_at else None,
                "sync_state": sync_state,
            },
            f"Torrent violation #{violations_count} on {server} ({ip}). Sanction: {sanction_label}",
            internal_user_id,
        )

        await self._notifier.notify_banned(
            cfg,
            username=username,
            telegram_id=telegram_id,
            violations_count=violations_count,
            is_permanent=is_permanent,
            unblock_at=unblock_at,
            server=server,
            ip=ip,
        )

        return {
            "ok": True,
            "status": "blocked" if sync_state == "synced" else "queued_for_block",
            "username": username,
            "violations_count": violations_count,
            "sanction": sanction_label,
            "unblock_at": unblock_at.isoformat() if unblock_at else None,
        }

    async def worker_tick(self, cfg: TBlockerSettings) -> dict[str, int]:
        """
        Выполняется периодически в worker-процессе:
        1. Дожимает pending_block (если Remnawave был недоступен в момент вебхука).
        2. Снимает истёкшие временные санкции и дожимает pending_unblock.
        """
        stats = {"retried_blocks": 0, "unblocked": 0}
        if not self._is_active_generation():
            return stats

        base_url = cfg.effective_panel_url(self._ctx.settings)
        token = cfg.effective_panel_token(self._ctx.settings)
        if not base_url or not token:
            return stats

        now = datetime.now(timezone.utc)

        # 1. Дожимаем pending_block
        async with self._ctx.session_factory() as session:
            pending_blocks = (
                await session.execute(
                    text(
                        """
                        SELECT username, panel_user_uuid
                        FROM ext_tblocker_sanctions
                        WHERE is_blocked = TRUE AND sync_state = 'pending_block'
                        LIMIT 50
                        """
                    )
                )
            ).mappings().all()

        for row in pending_blocks:
            if not self._is_active_generation():
                return stats
            username = row["username"]
            panel_uuid = row["panel_user_uuid"]
            try:
                if not panel_uuid:
                    pu = await self._panel.get_user_by_username(base_url, token, username)
                    panel_uuid = pu.uuid if pu else None
                if not panel_uuid:
                    continue
                await self._panel.disable_user(base_url, token, panel_uuid)
                async with self._ctx.session_factory() as session:
                    await session.execute(
                        text(
                            """
                            UPDATE ext_tblocker_sanctions
                            SET panel_user_uuid = :uuid,
                                sync_state = 'synced',
                                sync_error = NULL,
                                updated_at = NOW()
                            WHERE username = :username AND sync_state = 'pending_block'
                            """
                        ),
                        {"username": username, "uuid": panel_uuid},
                    )
                    await session.commit()
                stats["retried_blocks"] += 1
            except Exception as exc:
                logger.warning("Retry block failed for %s: %s", username, exc)
                async with self._ctx.session_factory() as session:
                    await session.execute(
                        text(
                            """
                            UPDATE ext_tblocker_sanctions
                            SET sync_error = :err, updated_at = NOW()
                            WHERE username = :username
                            """
                        ),
                        {"username": username, "err": str(exc)[:500]},
                    )
                    await session.commit()

        # 2. Авторазбан истёкших временных санкций и ретрай pending_unblock
        async with self._ctx.session_factory() as session:
            due_rows = (
                await session.execute(
                    text(
                        """
                        SELECT username, panel_user_uuid, telegram_id,
                               internal_user_id, violations_count
                        FROM ext_tblocker_sanctions
                        WHERE (
                            is_blocked = TRUE
                            AND is_permanent = FALSE
                            AND unblock_at IS NOT NULL
                            AND unblock_at <= :now
                        ) OR (
                            sync_state = 'pending_unblock'
                        )
                        LIMIT 50
                        """
                    ),
                    {"now": now},
                )
            ).mappings().all()

        for row in due_rows:
            if not self._is_active_generation():
                return stats
            username = row["username"]
            panel_uuid = row["panel_user_uuid"]
            try:
                if not panel_uuid:
                    pu = await self._panel.get_user_by_username(base_url, token, username)
                    panel_uuid = pu.uuid if pu else None
                if panel_uuid:
                    await self._panel.enable_user(base_url, token, panel_uuid)

                async with self._ctx.session_factory() as session:
                    updated = (
                        await session.execute(
                            text(
                                """
                                UPDATE ext_tblocker_sanctions
                                SET is_blocked = FALSE,
                                    unblock_at = NULL,
                                    sync_state = 'synced',
                                    sync_error = NULL,
                                    updated_at = NOW()
                                WHERE username = :username
                                  AND (
                                      (is_blocked = TRUE AND is_permanent = FALSE AND unblock_at <= :now)
                                      OR sync_state = 'pending_unblock'
                                  )
                                RETURNING username
                                """
                            ),
                            {"username": username, "now": now},
                        )
                    ).scalar_one_or_none()
                    await session.commit()

                if updated:
                    stats["unblocked"] += 1
                    await self._emit_audit(
                        "sanction.lifted",
                        {
                            "username": username,
                            "panel_user_uuid": panel_uuid or "",
                            "violations_count": row["violations_count"],
                            "manual": False,
                        },
                        f"Subscription automatically re-enabled after sanction expiration ({username})",
                        row["internal_user_id"],
                    )
                    await self._notifier.notify_unbanned(
                        cfg,
                        username=username,
                        telegram_id=row["telegram_id"],
                        manual=False,
                    )
            except Exception as exc:
                logger.error("Auto-unban failed for %s: %s", username, exc)
                async with self._ctx.session_factory() as session:
                    await session.execute(
                        text(
                            """
                            UPDATE ext_tblocker_sanctions
                            SET sync_state = 'pending_unblock',
                                sync_error = :err,
                                updated_at = NOW()
                            WHERE username = :username
                            """
                        ),
                        {"username": username, "err": str(exc)[:500]},
                    )
                    await session.commit()

        return stats

    async def manual_unblock(self, username: str, cfg: TBlockerSettings) -> dict[str, Any]:
        base_url = cfg.effective_panel_url(self._ctx.settings)
        token = cfg.effective_panel_token(self._ctx.settings)

        async with self._ctx.session_factory() as session:
            row = (
                await session.execute(
                    text(
                        """
                        SELECT panel_user_uuid, telegram_id, internal_user_id, violations_count
                        FROM ext_tblocker_sanctions
                        WHERE username = :username
                        """
                    ),
                    {"username": username},
                )
            ).mappings().first()

        if not row:
            return {"ok": False, "error": "not_found"}

        panel_uuid = row["panel_user_uuid"]
        if not panel_uuid:
            pu = await self._panel.get_user_by_username(base_url, token, username)
            panel_uuid = pu.uuid if pu else None

        if panel_uuid:
            await self._panel.enable_user(base_url, token, panel_uuid)

        async with self._ctx.session_factory() as session:
            await session.execute(
                text(
                    """
                    UPDATE ext_tblocker_sanctions
                    SET is_blocked = FALSE,
                        is_permanent = FALSE,
                        unblock_at = NULL,
                        sync_state = 'synced',
                        sync_error = NULL,
                        updated_at = NOW()
                    WHERE username = :username
                    """
                ),
                {"username": username},
            )
            await session.commit()

        await self._emit_audit(
            "sanction.lifted",
            {
                "username": username,
                "panel_user_uuid": panel_uuid or "",
                "violations_count": row["violations_count"],
                "manual": True,
            },
            f"Subscription manually unblocked by admin ({username})",
            row["internal_user_id"],
        )
        await self._notifier.notify_unbanned(
            cfg,
            username=username,
            telegram_id=row["telegram_id"],
            manual=True,
        )
        return {"ok": True}

    async def reset_violations(self, username: str) -> dict[str, Any]:
        async with self._ctx.session_factory() as session:
            res = (
                await session.execute(
                    text(
                        """
                        UPDATE ext_tblocker_sanctions
                        SET violations_count = 0, updated_at = NOW()
                        WHERE username = :username
                        RETURNING username
                        """
                    ),
                    {"username": username},
                )
            ).scalar_one_or_none()
            await session.commit()
        if not res:
            return {"ok": False, "error": "not_found"}
        return {"ok": True}

    async def list_sanctions(self, limit: int = 100) -> list[dict[str, Any]]:
        async with self._ctx.session_factory() as session:
            rows = (
                await session.execute(
                    text(
                        """
                        SELECT username, panel_user_uuid, violations_count, is_blocked,
                               is_permanent, sync_state, sync_error, blocked_at,
                               unblock_at, last_ip, last_server, updated_at
                        FROM ext_tblocker_sanctions
                        ORDER BY is_blocked DESC, updated_at DESC
                        LIMIT :limit
                        """
                    ),
                    {"limit": limit},
                )
            ).mappings().all()

        return [
            {
                "username": r["username"],
                "panel_user_uuid": r["panel_user_uuid"],
                "violations_count": r["violations_count"],
                "is_blocked": bool(r["is_blocked"]),
                "is_permanent": bool(r["is_permanent"]),
                "sync_state": r["sync_state"],
                "sync_error": r["sync_error"],
                "blocked_at": r["blocked_at"].isoformat() if r["blocked_at"] else None,
                "unblock_at": r["unblock_at"].isoformat() if r["unblock_at"] else None,
                "last_ip": r["last_ip"],
                "last_server": r["last_server"],
                "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None,
            }
            for r in rows
        ]

    async def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        async with self._ctx.session_factory() as session:
            rows = (
                await session.execute(
                    text(
                        """
                        SELECT id, event_hash, username, ip, server, action,
                               event_timestamp, outcome, sanction_applied, created_at
                        FROM ext_tblocker_events
                        ORDER BY id DESC
                        LIMIT :limit
                        """
                    ),
                    {"limit": limit},
                )
            ).mappings().all()

        return [
            {
                "id": r["id"],
                "event_hash": r["event_hash"],
                "username": r["username"],
                "ip": r["ip"],
                "server": r["server"],
                "action": r["action"],
                "event_timestamp": r["event_timestamp"],
                "outcome": r["outcome"],
                "sanction_applied": r["sanction_applied"],
                "created_at": r["created_at"].isoformat() if r["created_at"] else None,
            }
            for r in rows
        ]
