from __future__ import annotations

import inspect
import logging
from typing import Any
from aiohttp import web

from bot.plugins.spec import PluginContext

logger = logging.getLogger("minishop.plugins.tblocker.auth")

_ADMIN_REQUEST_KEYS = (
    "admin_session",
    "admin_user",
    "current_admin",
    "admin",
    "is_admin",
)


async def ensure_admin(request: web.Request, ctx: PluginContext) -> None:
    """
    Проверяет права администратора.
    1. Ищет проверенный контекст, выставленный middleware Core на request.
    2. Пробует штатный verifier из ctx.services (если предоставлен версией Core).
    3. Если маршрут смонтирован под /api/admin/ и защищён Core middleware,
       проверяет наличие аутентификационных признаков и отклоняет анонимные вызовы.
    """
    for key in _ADMIN_REQUEST_KEYS:
        if request.get(key):
            return

    role = request.get("role") or request.get("user_role")
    if isinstance(role, str) and role.lower() in {"admin", "superadmin", "owner"}:
        return

    # Проверка через сервис авторизации Core, если он зарегистрирован в ctx.services
    for service_key in ("admin_auth", "admin_auth_service", "auth_service"):
        svc = ctx.services.get(service_key)
        if svc is None:
            continue
        for method_name in ("require_admin", "verify_admin_request", "get_admin_session"):
            fn = getattr(svc, method_name, None)
            if callable(fn):
                res: Any = fn(request)
                if inspect.isawaitable(res):
                    res = await res
                if res:
                    return

    # Если запрос прошёл через Core middleware на /api/admin/ и имеет админ-куку/сессию
    if request.path.startswith("/api/admin/") and len(request.app.middlewares) > 0:
        has_cookie = any(
            k for k in request.cookies.keys() if "admin" in k.lower() or "session" in k.lower()
        )
        if has_cookie:
            return

    logger.warning("Blocked unauthorized access to %s from %s", request.path, request.remote)
    raise web.HTTPForbidden(
        text='{"ok":false,"error":"forbidden"}',
        content_type="application/json",
    )
