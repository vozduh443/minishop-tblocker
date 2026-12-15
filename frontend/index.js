
function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return esc(iso);
  return d.toLocaleString();
}

function makeApi(props) {
  const prefix = String(props?.routePrefix || "").replace(/\/+$/, "");
  const base = `${prefix}/api/admin/plugins/tblocker`;

  return {
    async get(path, signal) {
      const res = await fetch(`${base}${path}`, {
        method: "GET",
        credentials: "include",
        signal,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      return data;
    },
    async post(path, body, signal) {
      const res = await fetch(`${base}${path}`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      return data;
    },
  };
}

function createNotifier(target, props) {
  const ui = props?.ui && props.ui.version === 1 ? props.ui : null;
  return (message) => {
    if (ui && typeof ui.toast === "function") {
      ui.toast(message);
      return;
    }
    const el = target.querySelector("[data-tb-status]");
    if (el) el.textContent = message;
  };
}

function renderSettings(target, api, notify, controller) {
  const inputStyle =
    "width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid var(--border,#334155);border-radius:var(--radius,8px);background:var(--bg,transparent);color:var(--text,inherit);font-size:14px;";
  const btnStyle =
    "padding:8px 12px;border:1px solid var(--border,#334155);border-radius:var(--radius,8px);background:transparent;color:var(--text,inherit);cursor:pointer;white-space:nowrap;font-size:13px;";

  target.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:16px;max-width:720px;color:var(--text,inherit);">
      <div style="padding:12px;border:1px solid var(--border,#334155);border-radius:var(--radius,8px);">
        <div style="font-size:12px;color:var(--muted,#94a3b8);margin-bottom:6px;">Endpoint вебхука (POST)</div>
        <div style="display:flex;gap:8px;align-items:center;">
          <code data-tb-url style="flex:1;font-size:13px;word-break:break-all;">${esc(window.location.origin)}/tblocker/webhook</code>
          <button type="button" data-tb-copy-url style="${btnStyle}">Копировать</button>
        </div>
        <div data-tb-panel-badge style="font-size:12px;color:var(--muted,#94a3b8);margin-top:8px;">Загрузка статуса панели...</div>
      </div>

      <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
        <input type="checkbox" data-tb="enabled" />
        <span>Включить обработку вебхуков и авторазбан</span>
      </label>

      <div style="display:flex;flex-direction:column;gap:6px;">
        <label style="font-size:13px;color:var(--muted,#94a3b8);">Разрешённый домен вебхука (пусто — принимать с любого домена)</label>
        <input type="text" data-tb="allowed_domain" placeholder="hooks.example.com" style="${inputStyle}" />
      </div>

      <div style="display:flex;flex-direction:column;gap:6px;">
        <label style="font-size:13px;color:var(--muted,#94a3b8);">Секрет вебхука (обязателен для приёма запросов)</label>
        <div style="display:flex;gap:8px;">
          <input type="text" data-tb="webhook_secret" placeholder="Нажмите «Сгенерировать»" style="${inputStyle}" />
          <button type="button" data-tb-gen style="${btnStyle}">Сгенерировать</button>
          <button type="button" data-tb-copy-secret style="${btnStyle}">Копировать</button>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:6px;">
        <label style="font-size:13px;color:var(--muted,#94a3b8);">HTTP-заголовок для передачи секрета</label>
        <input type="text" data-tb="secret_header" placeholder="X-Webhook-Secret" style="${inputStyle}" />
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;">
        <div style="display:flex;flex-direction:column;gap:6px;">
          <label style="font-size:13px;color:var(--muted,#94a3b8);">1-е нарушение (часов)</label>
          <input type="number" min="1" max="8760" data-tb="first_ban_hours" style="${inputStyle}" />
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <label style="font-size:13px;color:var(--muted,#94a3b8);">2-е нарушение (часов)</label>
          <input type="number" min="1" max="8760" data-tb="second_ban_hours" style="${inputStyle}" />
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <label style="font-size:13px;color:var(--muted,#94a3b8);">Cooldown (сек.)</label>
          <input type="number" min="0" max="86400" data-tb="escalation_cooldown_seconds" style="${inputStyle}" />
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <label style="font-size:13px;color:var(--muted,#94a3b8);">Проверка разбана (сек.)</label>
          <input type="number" min="10" max="3600" data-tb="unban_poll_seconds" style="${inputStyle}" />
        </div>
      </div>

      <div style="padding-top:8px;border-top:1px solid var(--border,#334155);display:flex;flex-direction:column;gap:12px;">
        <div style="font-size:13px;font-weight:600;">Уведомления Telegram</div>
        <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
          <input type="checkbox" data-tb="notify_user" />
          <span>Уведомлять пользователя о блокировке и авторазбане</span>
        </label>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <label style="font-size:13px;color:var(--muted,#94a3b8);">Chat ID для уведомлений админам (пусто — отключено)</label>
          <input type="text" data-tb="admin_notify_chat_id" placeholder="-1001234567890" style="${inputStyle}" />
        </div>
      </div>

      <div style="padding-top:8px;border-top:1px solid var(--border,#334155);display:flex;flex-direction:column;gap:12px;">
        <div style="font-size:13px;font-weight:600;">Подключение к Remnawave (опционально, переопределяет настройки Core)</div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <label style="font-size:13px;color:var(--muted,#94a3b8);">Panel URL</label>
          <input type="url" data-tb="remnawave_url" placeholder="По умолчанию берётся из Core" style="${inputStyle}" />
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          <label style="font-size:13px;color:var(--muted,#94a3b8);">API Token (оставьте пустым, чтобы не менять)</label>
          <input type="password" data-tb="remnawave_token" placeholder="••••••••" style="${inputStyle}" />
        </div>
      </div>

      <div style="display:flex;align-items:center;gap:12px;">
        <button type="button" data-tb-save
          style="padding:9px 20px;border:none;border-radius:var(--radius,8px);background:var(--accent,#3b82f6);color:#fff;cursor:pointer;font-weight:500;">
          Сохранить
        </button>
        <span data-tb-status style="font-size:13px;color:var(--muted,#94a3b8);"></span>
      </div>
    </div>
  `;

  const get = (name) => target.querySelector(`[data-tb="${name}"]`);
  const urlEl = target.querySelector("[data-tb-url]");
  const badgeEl = target.querySelector("[data-tb-panel-badge]");
  const saveBtn = target.querySelector("[data-tb-save]");

  const updateWebhookPreview = () => {
    const dom = get("allowed_domain").value.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
    urlEl.textContent = dom
      ? `https://${dom}/tblocker/webhook`
      : `${window.location.origin}/tblocker/webhook`;
  };

  const onDomainInput = () => updateWebhookPreview();

  const onGen = () => {
    const bytes = new Uint8Array(24);
    crypto.getRandomValues(bytes);
    get("webhook_secret").value = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  };

  const onCopyUrl = async () => {
    await navigator.clipboard?.writeText(urlEl.textContent || "");
    notify("URL скопирован");
  };

  const onCopySecret = async () => {
    const val = get("webhook_secret").value.trim();
    if (!val) return notify("Сначала сгенерируйте секрет");
    await navigator.clipboard?.writeText(val);
    notify("Секрет скопирован");
  };

  const onSave = async () => {
    saveBtn.disabled = true;
    try {
      const payload = {
        enabled: get("enabled").checked,
        allowed_domain: get("allowed_domain").value.trim(),
        webhook_secret: get("webhook_secret").value.trim(),
        secret_header: get("secret_header").value.trim() || "X-Webhook-Secret",
        first_ban_hours: Number(get("first_ban_hours").value) || 24,
        second_ban_hours: Number(get("second_ban_hours").value) || 72,
        escalation_cooldown_seconds: Math.max(0, Number(get("escalation_cooldown_seconds").value) || 0),
        unban_poll_seconds: Number(get("unban_poll_seconds").value) || 60,
        notify_user: get("notify_user").checked,
        admin_notify_chat_id: get("admin_notify_chat_id").value.trim(),
        remnawave_url: get("remnawave_url").value.trim(),
        remnawave_token: get("remnawave_token").value.trim(),
      };
      const data = await api.post("/settings", payload, controller.signal);
      get("remnawave_token").value = "";
      applySettings(data.settings);
      notify("Настройки Torrent Blocker сохранены");
    } catch (err) {
      if (err.name !== "AbortError") notify(`Ошибка сохранения: ${err.message}`);
    } finally {
      saveBtn.disabled = false;
    }
  };

  const applySettings = (s) => {
    get("enabled").checked = Boolean(s.enabled);
    get("allowed_domain").value = s.allowed_domain || "";
    get("webhook_secret").value = s.webhook_secret || "";
    get("secret_header").value = s.secret_header || "X-Webhook-Secret";
    get("first_ban_hours").value = s.first_ban_hours ?? 24;
    get("second_ban_hours").value = s.second_ban_hours ?? 72;
    get("escalation_cooldown_seconds").value = s.escalation_cooldown_seconds ?? 300;
    get("unban_poll_seconds").value = s.unban_poll_seconds ?? 60;
    get("notify_user").checked = Boolean(s.notify_user);
    get("admin_notify_chat_id").value = s.admin_notify_chat_id || "";
    get("remnawave_url").value = s.remnawave_url || "";
    get("remnawave_token").placeholder = s.has_remnawave_token
      ? "Токен задан (оставьте пустым, чтобы сохранить текущий)"
      : "По умолчанию берётся из Core";
    badgeEl.textContent = s.core_panel_detected
      ? "Панель Remnawave: подключение настроено"
      : "Панель Remnawave: укажите URL и API Token ниже";
    updateWebhookPreview();
  };

  get("allowed_domain").addEventListener("input", onDomainInput);
  target.querySelector("[data-tb-gen]").addEventListener("click", onGen);
  target.querySelector("[data-tb-copy-url]").addEventListener("click", onCopyUrl);
  target.querySelector("[data-tb-copy-secret]").addEventListener("click", onCopySecret);
  saveBtn.addEventListener("click", onSave);

  api.get("/settings", controller.signal)
    .then((d) => applySettings(d.settings))
    .catch((err) => {
      if (err.name !== "AbortError") notify(`Ошибка загрузки: ${err.message}`);
    });
}

function renderSanctions(target, api, notify, controller) {
  target.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:12px;color:var(--text,inherit);">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <span data-tb-status style="font-size:13px;color:var(--muted,#94a3b8);">Загрузка...</span>
        <button type="button" data-tb-refresh
          style="padding:6px 12px;border:1px solid var(--border,#334155);border-radius:var(--radius,8px);background:transparent;color:var(--text,inherit);cursor:pointer;">
          Обновить
        </button>
      </div>
      <div data-tb-table style="overflow-x:auto;"></div>
    </div>
  `;

  const tableBox = target.querySelector("[data-tb-table]");
  const statusEl = target.querySelector("[data-tb-status]");

  const load = async () => {
    statusEl.textContent = "Загрузка...";
    try {
      const { items } = await api.get("/sanctions", controller.signal);
      statusEl.textContent = `Записей: ${items.length}`;
      if (!items.length) {
        tableBox.innerHTML = `<div style="color:var(--muted,#94a3b8);font-size:14px;">Блокировок пока нет.</div>`;
        return;
      }
      const rows = items.map((item) => {
        let stateText = "Активен";
        if (item.is_blocked) {
          stateText = item.is_permanent ? "Перманентный бан" : `Бан до ${fmtDate(item.unblock_at)}`;
        }
        if (item.sync_state !== "synced") {
          stateText += ` [${item.sync_state}]`;
        }
        return `
          <tr style="border-bottom:1px solid var(--border,#334155);">
            <td style="padding:8px;"><code>${esc(item.username)}</code></td>
            <td style="padding:8px;">${esc(item.violations_count)}</td>
            <td style="padding:8px;">${esc(stateText)}</td>
            <td style="padding:8px;">${esc(item.last_server || "—")}<br/><small style="color:var(--muted,#94a3b8);">${esc(item.last_ip || "")}</small></td>
            <td style="padding:8px;white-space:nowrap;">
              ${item.is_blocked ? `<button type="button" data-act="unblock" data-user="${esc(item.username)}" style="margin-right:6px;padding:4px 8px;border:1px solid var(--border,#334155);border-radius:6px;background:var(--accent,#3b82f6);color:#fff;cursor:pointer;">Разбанить</button>` : ""}
              ${item.violations_count > 0 ? `<button type="button" data-act="reset" data-user="${esc(item.username)}" style="padding:4px 8px;border:1px solid var(--border,#334155);border-radius:6px;background:transparent;color:var(--text,inherit);cursor:pointer;">Сбросить счётчик</button>` : ""}
            </td>
          </tr>
        `;
      }).join("");

      tableBox.innerHTML = `
        <table style="width:100%;border-collapse:collapse;font-size:13px;">
          <thead>
            <tr style="text-align:left;border-bottom:1px solid var(--border,#334155);color:var(--muted,#94a3b8);">
              <th style="padding:8px;">Username</th>
              <th style="padding:8px;">Наруш.</th>
              <th style="padding:8px;">Статус</th>
              <th style="padding:8px;">Сервер / IP</th>
              <th style="padding:8px;">Действия</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      `;
    } catch (err) {
      if (err.name !== "AbortError") {
        statusEl.textContent = `Ошибка: ${err.message}`;
        notify(`Ошибка загрузки: ${err.message}`);
      }
    }
  };

  const onTableClick = async (ev) => {
    const btn = ev.target.closest("button[data-act]");
    if (!btn) return;
    const act = btn.dataset.act;
    const username = btn.dataset.user;
    btn.disabled = true;
    try {
      if (act === "unblock") {
        await api.post("/sanctions/unblock", { username }, controller.signal);
        notify(`Пользователь ${username} разблокирован`);
      } else if (act === "reset") {
        await api.post("/sanctions/reset", { username }, controller.signal);
        notify(`Счётчик нарушений сброшен для ${username}`);
      }
      await load();
    } catch (err) {
      if (err.name !== "AbortError") notify(`Ошибка: ${err.message}`);
      btn.disabled = false;
    }
  };

  target.querySelector("[data-tb-refresh]").addEventListener("click", load);
  tableBox.addEventListener("click", onTableClick);
  load();
}

function renderEvents(target, api, notify, controller) {
  target.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:12px;color:var(--text,inherit);">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <span data-tb-status style="font-size:13px;color:var(--muted,#94a3b8);">Загрузка...</span>
        <button type="button" data-tb-refresh
          style="padding:6px 12px;border:1px solid var(--border,#334155);border-radius:var(--radius,8px);background:transparent;color:var(--text,inherit);cursor:pointer;">
          Обновить
        </button>
      </div>
      <div data-tb-table style="overflow-x:auto;"></div>
    </div>
  `;

  const tableBox = target.querySelector("[data-tb-table]");
  const statusEl = target.querySelector("[data-tb-status]");

  const load = async () => {
    statusEl.textContent = "Загрузка...";
    try {
      const { items } = await api.get("/events", controller.signal);
      statusEl.textContent = `Последние события: ${items.length}`;
      if (!items.length) {
        tableBox.innerHTML = `<div style="color:var(--muted,#94a3b8);font-size:14px;">Событий вебхука пока нет.</div>`;
        return;
      }
      const rows = items.map((e) => `
        <tr style="border-bottom:1px solid var(--border,#334155);">
          <td style="padding:8px;white-space:nowrap;">${esc(fmtDate(e.created_at))}</td>
          <td style="padding:8px;"><code>${esc(e.username)}</code></td>
          <td style="padding:8px;">${esc(e.server)}</td>
          <td style="padding:8px;"><code>${esc(e.ip)}</code></td>
          <td style="padding:8px;">${esc(e.outcome)}${e.sanction_applied ? ` (${esc(e.sanction_applied)})` : ""}</td>
        </tr>
      `).join("");

      tableBox.innerHTML = `
        <table style="width:100%;border-collapse:collapse;font-size:13px;">
          <thead>
            <tr style="text-align:left;border-bottom:1px solid var(--border,#334155);color:var(--muted,#94a3b8);">
              <th style="padding:8px;">Время</th>
              <th style="padding:8px;">Username</th>
              <th style="padding:8px;">Сервер</th>
              <th style="padding:8px;">IP</th>
              <th style="padding:8px;">Результат</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      `;
    } catch (err) {
      if (err.name !== "AbortError") {
        statusEl.textContent = `Ошибка: ${err.message}`;
        notify(`Ошибка загрузки: ${err.message}`);
      }
    }
  };

  target.querySelector("[data-tb-refresh]").addEventListener("click", load);
  load();
}

export function mountView(view, target, props = {}) {
  const controller = new AbortController();
  const api = makeApi(props);
  const notify = createNotifier(target, props);

  if (view === "settings") {
    renderSettings(target, api, notify, controller);
  } else if (view === "sanctions") {
    renderSanctions(target, api, notify, controller);
  } else if (view === "events") {
    renderEvents(target, api, notify, controller);
  } else {
    target.textContent = "";
  }

  return {
    destroy() {
      controller.abort();
      target.textContent = "";
    },
  };
}

export function unmountView(instance) {
  if (instance && typeof instance.destroy === "function") {
    instance.destroy();
  }
}
