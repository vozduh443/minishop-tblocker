from __future__ import annotations

import dataclasses
from sqlalchemy import text
from db.migrator import Migration

SQL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS ext_tblocker_settings (
        id SMALLINT PRIMARY KEY CHECK (id = 1),
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        allowed_domain VARCHAR(255) NOT NULL DEFAULT '',
        webhook_secret VARCHAR(255) NOT NULL DEFAULT '',
        secret_header VARCHAR(128) NOT NULL DEFAULT 'X-Webhook-Secret',
        remnawave_url VARCHAR(512) NOT NULL DEFAULT '',
        remnawave_token VARCHAR(512) NOT NULL DEFAULT '',
        first_ban_hours INTEGER NOT NULL DEFAULT 24,
        second_ban_hours INTEGER NOT NULL DEFAULT 72,
        escalation_cooldown_seconds INTEGER NOT NULL DEFAULT 300,
        unban_poll_seconds INTEGER NOT NULL DEFAULT 60,
        notify_user BOOLEAN NOT NULL DEFAULT TRUE,
        admin_notify_chat_id VARCHAR(64) NOT NULL DEFAULT '',
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    INSERT INTO ext_tblocker_settings (id) VALUES (1)
    ON CONFLICT (id) DO NOTHING
    """,
    """
    CREATE TABLE IF NOT EXISTS ext_tblocker_events (
        id BIGSERIAL PRIMARY KEY,
        event_hash VARCHAR(64) NOT NULL UNIQUE,
        username VARCHAR(255) NOT NULL,
        ip VARCHAR(64) NOT NULL,
        server VARCHAR(255) NOT NULL,
        action VARCHAR(32) NOT NULL,
        event_timestamp VARCHAR(64) NOT NULL,
        outcome VARCHAR(32) NOT NULL DEFAULT 'blocked',
        sanction_applied VARCHAR(32),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_ext_tblocker_events_username_created
        ON ext_tblocker_events (username, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_ext_tblocker_events_created
        ON ext_tblocker_events (created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS ext_tblocker_sanctions (
        username VARCHAR(255) PRIMARY KEY,
        panel_user_uuid VARCHAR(64),
        telegram_id BIGINT,
        internal_user_id BIGINT,
        violations_count INTEGER NOT NULL DEFAULT 0,
        is_blocked BOOLEAN NOT NULL DEFAULT FALSE,
        is_permanent BOOLEAN NOT NULL DEFAULT FALSE,
        sync_state VARCHAR(32) NOT NULL DEFAULT 'synced',
        sync_error TEXT,
        blocked_at TIMESTAMPTZ,
        unblock_at TIMESTAMPTZ,
        last_violation_at TIMESTAMPTZ,
        last_ip VARCHAR(64),
        last_server VARCHAR(255),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_ext_tblocker_sanctions_unblock
        ON ext_tblocker_sanctions (is_blocked, is_permanent, unblock_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_ext_tblocker_sanctions_sync
        ON ext_tblocker_sanctions (sync_state)
        WHERE sync_state <> 'synced'
    """,
)


async def _up_0001(conn) -> None:
    for stmt in SQL_STATEMENTS:
        await conn.execute(text(stmt.strip()))


def _build_migration(migration_id: str, up_fn, sql_stmts: tuple[str, ...]) -> Migration:
    field_names = {f.name for f in dataclasses.fields(Migration)}
    kwargs: dict = {"id": migration_id}

    if "up" in field_names:
        kwargs["up"] = up_fn
    elif "apply" in field_names:
        kwargs["apply"] = up_fn
    elif "fn" in field_names:
        kwargs["fn"] = up_fn
    elif "sql" in field_names:
        kwargs["sql"] = ";\n".join(s.strip() for s in sql_stmts) + ";"
    elif "statements" in field_names:
        kwargs["statements"] = sql_stmts

    if "description" in field_names:
        kwargs["description"] = "Create ext_tblocker_* tables"

    return Migration(**kwargs)


def get_migrations() -> list[Migration]:
    return [_build_migration("tblocker.0001_initial", _up_0001, SQL_STATEMENTS)]
