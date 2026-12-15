
from __future__ import annotations

import asyncio
import dataclasses
import hmac
import logging
from pathlib import Path

from aiohttp import web
from bot.plugins.spec import Plugin, PluginContext, WorkerTaskSpec

from .auth import ensure_admin
from .migrations import get_migrations
from .notifier import TBlockerNotifier
from .panel_adapter import PanelAdapterError, RemnawavePanelAdapter
from .service import TBlockerService
from .settings_store import SettingsStore, normalize_domain

logger = logging.getLogger("minishop.plugins.tblocker")


def _extract_request_host(request: web.Request) -> str:
    forwarded = request.headers.get("X-Forwarded-Host", "")
    if forwarded:
        host = forwarded.split(",", 1)[0].strip()
    else:
        host = request.host or request.headers.get("Host", "")
    return normalize_domain(host)


def _build_worker_spec(name: str, coro_factory) -> WorkerTaskSpec:
    field_names = {f.name for f in dataclasses.fields(WorkerTaskSpec)}
    kwargs = {"name": name}
    if "coroutine_factory" in field_names:
        kwargs["coroutine_factory"] = coro_factory
    elif "factory" in field_names:
        kwargs["factory"] = coro_factory
    elif "coro" in field_names:
        kwargs["coro"] = coro_factory
    elif "fn" in field_names:
        kwargs["fn"] = coro_factory
    elif "handler" in field_names:
        kwargs["handler"] = coro_factory
    return WorkerTaskSpec(**kwargs)


class TBlockerPlugin(Plugin):
    name = "tblocker"
    version = "1.0.0"

    def setup(self, ctx: PluginContext) -> None:
        store = SettingsStore(ctx)
        panel = RemnawavePanelAdapter()
        notifier = TBlockerNotifier(ctx)
        service = TBlockerService(ctx, panel, notifier, self.name)

        ctx.services["tblocker_store"] = store
        ctx.services["tblocker_panel"] = panel
        ctx.services["tblocker_service"] = service

    def migrations(self):
        return get_migrations()

    def locales_dir(self) -> Path | None:
        return Path(__file__).resolve().parent / "locales"

    def setup_web(self, ctx: PluginContext, app: web.Application, *, scope: str) -> None:
        store: SettingsStore = ctx.services["tblocker_store"]
        panel: RemnawavePanelAdapter = ctx.services["tblocker_panel"]
        service: TBlockerService = ctx.services["tblocker_service"]

        async def _on_cleanup(_app: web.Application) -> None:
            await panel.close()

        app.on_cleanup.append(_on_cleanup)

        if scope == "webhooks":
            async def handle_webhook(request: web.Request) -> web.Response:
                cfg = await store.load()
                if not cfg.enabled:
                    return web.json_response({"ok": True, "status": "disabled"}, status=200)

                # Проверка заданного домена (если указан в настройках)
                if cfg.allowed_domain:
                    req_host = _extract_request_host(request)
                    if req_host != cfg.allowed_domain:
                        logger.warning(
                            "Rejected tblocker webhook for host %r (expected %r)",
                            req_host, cfg.allowed_domain,
                        )
                        return web.json_response({"ok": False, "error": "domain_not_allowed"}, status=403)

                # Обязательная проверка секрета в HTTP-заголовке
                if not cfg.webhook_secret:
                    logger.error("tblocker webhook rejected: webhook_secret is not configured")
                    return web.json_response(
                        {"ok": False, "error": "webhook_secret_not_configured"}, status=503
                    )

                provided = request.headers.get(cfg.secret_header, "")
                if (
                    cfg.secret_header.lower() == "authorization"
                    and provided.lower().startswith("bearer ")
                ):
                    provided = provided[7:].strip()

                if not provided or not hmac.compare_digest(provided, cfg.webhook_secret):
                    return web.json_response({"ok": False, "error": "unauthorized"}, status=401)

                try:
                    payload = await request.json()
                except Exception:
                    return web.json_response({"ok": False, "error": "invalid_json"}, status=400)

                if not isinstance(payload, dict):
                    return web.json_response({"ok": False, "error": "invalid_payload"}, status=400)

                result = await service.handle_violation(payload, cfg)
                return web.json_response(result, status=200)

            app.router.add_post("/tblocker/webhook", handle_webhook)
            logger.info("Registered tblocker webhook at POST /tblocker/webhook")

        elif scope == "webapp":
            base = "/api/admin/plugins/tblocker"

            async def get_settings(request: web.Request) -> web.Response:
                await ensure_admin(request, ctx)
                cfg = await store.load()
                return web.json_response(
                    {"ok": True, "settings": cfg.to_admin_dict(ctx.settings)}
                )

            async def save_settings(request: web.Request) -> web.Response:
                await ensure_admin(request, ctx)
                try:
                    body = await request.json()
                except Exception:
                    return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
                if not isinstance(body, dict):
                    return web.json_response({"ok": False, "error": "invalid_payload"}, status=400)
                cfg = await store.save(body)
                return web.json_response(
                    {"ok": True, "settings": cfg.to_admin_dict(ctx.settings)}
                )

            async def get_sanctions(request: web.Request) -> web.Response:
                await ensure_admin(request, ctx)
                items = await service.list_sanctions(limit=200)
                return web.json_response({"ok": True, "items": items})

            async def post_unblock(request: web.Request) -> web.Response:
                await ensure_admin(request, ctx)
                try:
                    body = await request.json()
                except Exception:
                    return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
                username = str((body or {}).get("username", "")).strip()
                if not username:
                    return web.json_response({"ok": False, "error": "username_required"}, status=400)
                cfg = await store.load()
                try:
                    res = await service.manual_unblock(username, cfg)
                except PanelAdapterError as exc:
                    return web.json_response({"ok": False, "error": str(exc)}, status=502)
                return web.json_response(res, status=200 if res.get("ok") else 404)

            async def post_reset(request: web.Request) -> web.Response:
                await ensure_admin(request, ctx)
                try:
                    body = await request.json()
                except Exception:
                    return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
                username = str((body or {}).get("username", "")).strip()
                if not username:
                    return web.json_response({"ok": False, "error": "username_required"}, status=400)
                res = await service.reset_violations(username)
                return web.json_response(res, status=200 if res.get("ok") else 404)

            async def get_events(request: web.Request) -> web.Response:
                await ensure_admin(request, ctx)
                items = await service.list_events(limit=100)
                return web.json_response({"ok": True, "items": items})

            app.router.add_get(f"{base}/settings", get_settings)
            app.router.add_post(f"{base}/settings", save_settings)
            app.router.add_get(f"{base}/sanctions", get_sanctions)
            app.router.add_post(f"{base}/sanctions/unblock", post_unblock)
            app.router.add_post(f"{base}/sanctions/reset", post_reset)
            app.router.add_get(f"{base}/events", get_events)
            logger.info("Registered tblocker admin API under %s/*", base)

    def worker_tasks(self, ctx: PluginContext) -> list[WorkerTaskSpec]:
        store: SettingsStore = ctx.services["tblocker_store"]
        panel: RemnawavePanelAdapter = ctx.services["tblocker_panel"]
        service: TBlockerService = ctx.services["tblocker_service"]

        async def sync_and_unban_loop() -> None:
            try:
                while True:
                    poll_seconds = 60
                    try:
                        cfg = await store.load()
                        poll_seconds = cfg.unban_poll_seconds
                        if cfg.enabled:
                            stats = await service.worker_tick(cfg)
                            if stats["retried_blocks"] or stats["unblocked"]:
                                logger.info(
                                    "tblocker worker tick: retried_blocks=%d unblocked=%d",
                                    stats["retried_blocks"],
                                    stats["unblocked"],
                                )
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.exception("Unhandled error in tblocker worker loop")
                    await asyncio.sleep(poll_seconds)
            finally:
                await panel.close()

        return [_build_worker_spec("tblocker_sync_unban_loop", sync_and_unban_loop)]


plugin = TBlockerPlugin()
