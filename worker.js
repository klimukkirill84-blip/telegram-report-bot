const REASONS = {
  spam: "Спам",
  scam: "Мошенничество / мошенническая схема",
  threats: "Угрозы",
  impersonation: "Выдаёт себя за другого",
  other: "Другое"
};

const KEYWORDS = {
  scam: ["гарантированн", "удвой", "переведи", "предоплат", "инвестици", "верну в 2 раза", "seed phrase", "приватный ключ"],
  spam: ["подпишись", "розыгрыш", "заработок без", "переходи по ссылке", "рассылка"],
  threats: ["убью", "найду тебя", "угрож", "солью данные", "расправ"]
};

function esc(v) {
  return String(v ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
}
async function api(env, method, payload) {
  const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST", headers: {"content-type":"application/json"}, body: JSON.stringify(payload)
  });
  const data = await r.json();
  if (!r.ok || !data.ok) throw new Error(data.description || `Telegram API ${r.status}`);
  return data;
}
async function send(env, chatId, text, extra = {}) {
  return api(env, "sendMessage", {chat_id: chatId, text, parse_mode:"HTML", disable_web_page_preview:true, ...extra});
}
async function save(env, chatId, target, reason, evidence, sourceText = "") {
  if (!env.DB) return false;
  await env.DB.prepare(
    "INSERT INTO reports (chat_id, target, reason, evidence, source_text, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(String(chatId), target, reason, evidence, sourceText.slice(0, 12000), new Date().toISOString()).run();
  return true;
}
async function getFlow(env, chatId) {
  if (!env.DB) return null;
  const row = await env.DB.prepare("SELECT step, payload FROM flows WHERE chat_id = ?").bind(String(chatId)).first();
  if (!row) return null;
  try { return {step:row.step, payload:JSON.parse(row.payload)}; } catch { return null; }
}
async function setFlow(env, chatId, step, payload) {
  if (!env.DB) return;
  await env.DB.prepare(
    "INSERT INTO flows (chat_id, step, payload, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(chat_id) DO UPDATE SET step=excluded.step, payload=excluded.payload, updated_at=excluded.updated_at"
  ).bind(String(chatId), step, JSON.stringify(payload), new Date().toISOString()).run();
}
async function clearFlow(env, chatId) {
  if (env.DB) await env.DB.prepare("DELETE FROM flows WHERE chat_id = ?").bind(String(chatId)).run();
}
function inspect(text) {
  const lower = text.toLowerCase();
  const hits = [];
  for (const [kind, words] of Object.entries(KEYWORDS)) {
    const found = words.filter(w => lower.includes(w));
    if (found.length) hits.push(`${REASONS[kind]}: ${found.slice(0,4).join(", ")}`);
  }
  return hits;
}
function extractText(message) {
  return message.text || message.caption || "";
}

function decodeHtml(s) {
  return s.replace(/&amp;/g, "&").replace(/&quot;/g, String.fromCharCode(34))
    .replace(/&#39;|&#x27;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&nbsp;/g, " ");
}
function stripHtml(s) {
  return decodeHtml(s.replace(/<br\s*\/?>/gi, "\n").replace(/<\/div>/gi, "\n").replace(/<[^>]*>/g, ""))
    .replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
}
async function scanPublicChannel(username) {
  const name = username.replace(/^@/, "").trim();
  if (!/^[A-Za-z0-9_]{5,32}$/.test(name)) throw new Error("Неверный username.");
  const response = await fetch("https://t.me/s/" + encodeURIComponent(name), {headers: {"user-agent":"Mozilla/5.0"}});
  if (!response.ok) throw new Error("Публичная страница недоступна (HTTP " + response.status + ").");
  const html = await response.text();
  if (!html.includes("tgme_widget_message")) throw new Error("Не нашёл публичную ленту. Это может быть личный аккаунт, закрытый канал или username не существует.");
  const posts = [];
  const re = /<div class="tgme_widget_message_wrap[^"]*"[^>]*>[\s\S]*?<div class="tgme_widget_message[^"]*"[^>]*data-post="([^"]+)"[\s\S]*?<div class="tgme_widget_message_text[^"]*"[^>]*>([\s\S]*?)<\/div>/g;
  let m;
  while ((m = re.exec(html)) !== null && posts.length < 40) {
    const body = stripHtml(m[2]);
    if (body) posts.push({url:"https://t.me/" + m[1], text:body});
  }
  return posts;
}
async function handle(env, m) {
  const chat = m.chat.id;
  const text = extractText(m).trim();
  const cmd = text.split(/\s+/)[0].split("@")[0].toLowerCase();

  if (cmd === "/start" || cmd === "/help") {
    await send(env, chat,
      "<b>Привет! Я помощник по проверке публичных публикаций Telegram.</b>\n\n" +
      "• Нажми /new — пошагово подготовить обращение.\n" +
      "• Перешли мне публичный пост или отправь его текст — я отмечу возможные признаки нарушений.\n" +
      "• /history — последние сохранённые черновики.\n" +
      "• /cancel — отменить заполнение.\n\n" +
      "Анализ автоматический и предварительный: совпадение слов не доказывает нарушение. Бот не отправляет жалобы за тебя."
    );
    return;
  }
  if (cmd === "/scan") {
    const username = text.split(/\s+/)[1];
    if (!username) { await send(env, chat, "Использование: /scan @username\nПроверяются только публичные каналы."); return; }
    await send(env, chat, "Ищу доступные публикации @" + esc(username.replace(/^@/, "")) + "…");
    try {
      const posts = await scanPublicChannel(username);
      if (!posts.length) { await send(env, chat, "Публичная лента найдена, но текстовых публикаций для проверки не обнаружено."); return; }
      const findings = posts.map(post => ({post, hits:inspect(post.text)})).filter(x => x.hits.length);
      if (env.DB) for (const item of findings) await save(env, chat, "@" + username.replace(/^@/, ""), item.hits.join("; "), item.post.url, item.post.text);
      const summary = findings.slice(0, 12).map((item, i) => "\n\n<b>" + (i+1) + ". Возможные признаки:</b> " + item.hits.map(esc).join("; ") + "\n" + esc(item.post.url) + "\n" + esc(item.post.text.slice(0,700))).join("");
      await send(env, chat, "Проверено публикаций: <b>" + posts.length + "</b>\nКандидатов для ручной проверки: <b>" + findings.length + "</b>" + (summary || "\nСовпадений по ключевым признакам не найдено.") + "\n\nЭто предварительный фильтр, а не доказательство нарушения. Проверь контекст вручную." + (env.DB && findings.length ? "\nКандидаты сохранены в /history." : ""));
    } catch (e) {
      await send(env, chat, "Не удалось выполнить поиск: " + esc(e.message) + "\n\nTelegram не предоставляет историю личного аккаунта по username. Поиск возможен только по публичной ленте канала.");
    }
    return;
  }

  if (cmd === "/cancel") {
    await clearFlow(env, chat);
    await send(env, chat, "Заполнение отменено.");
    return;
  }
  if (cmd === "/new") {
    if (!env.DB) {
      await send(env, chat, "Для пошагового режима нужна база Cloudflare D1. Пока можешь отправить пост мне для анализа.");
      return;
    }
    await setFlow(env, chat, "target", {});
    await send(env, chat, "Шаг 1/3. Пришли @username, ссылку на публичный канал или ссылку на конкретный пост.");
    return;
  }
  if (cmd === "/history") {
    if (!env.DB) { await send(env, chat, "История пока недоступна: база D1 ещё не подключена."); return; }
    const rows = await env.DB.prepare("SELECT id, target, reason, created_at FROM reports WHERE chat_id = ? ORDER BY id DESC LIMIT 10").bind(String(chat)).all();
    if (!rows.results?.length) { await send(env, chat, "Сохранённых черновиков пока нет."); return; }
    const body = rows.results.map(x => `#${x.id} • ${esc(x.target)} • ${esc(x.reason)} • ${esc(x.created_at)}`).join("\n");
    await send(env, chat, "<b>Последние черновики</b>\n" + body);
    return;
  }

  const flow = await getFlow(env, chat);
  if (flow && text) {
    if (flow.step === "target") {
      flow.payload.target = text.slice(0, 500);
      await setFlow(env, chat, "reason", flow.payload);
      await send(env, chat, "Шаг 2/3. Укажи причину: spam, scam, threats, impersonation или other.");
      return;
    }
    if (flow.step === "reason") {
      const key = text.toLowerCase();
      if (!REASONS[key]) { await send(env, chat, "Выбери один вариант: spam, scam, threats, impersonation, other."); return; }
      flow.payload.reasonKey = key;
      await setFlow(env, chat, "evidence", flow.payload);
      await send(env, chat, "Шаг 3/3. Пришли ссылку на пост/сообщение и кратко опиши факты. Если доказательств нет, напиши «нет».");
      return;
    }
    if (flow.step === "evidence") {
      const evidence = text.slice(0, 4000);
      const ok = await save(env, chat, flow.payload.target, REASONS[flow.payload.reasonKey], evidence);
      await clearFlow(env, chat);
      await send(env, chat,
        "<b>Черновик готов</b>\n\n" +
        `Объект: ${esc(flow.payload.target)}\nПричина: ${esc(REASONS[flow.payload.reasonKey])}\nДоказательства: ${esc(evidence)}\n\n` +
        (ok ? "Черновик сохранён в истории." : "База не подключена — сохрани этот текст самостоятельно.") +
        "\nПроверь факты и отправляй обращение только при реальном нарушении."
      );
      return;
    }
  }

  if (text && !text.startsWith("/")) {
    const hits = inspect(text);
    const preview = text.slice(0, 3500);
    await send(env, chat,
      "<b>Предварительный разбор публикации</b>\n\n" +
      (hits.length ? "Возможные текстовые признаки:\n" + hits.map(esc).join("\n") : "По простым ключевым словам явных признаков не найдено.") +
      "\n\n<b>Текст для проверки:</b>\n" + esc(preview) +
      "\n\nЭто не подтверждение нарушения. Проверь контекст, автора, дату и исходную ссылку. Для сохранения и пошагового режима подключи D1."
    );
    return;
  }
  await send(env, chat, "Напиши /help для списка команд.");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/") return Response.json({status:"ok", service:"telegram-report-bot"});
    if (request.method === "GET" && url.pathname === "/setup") {
      if (!env.BOT_TOKEN || !env.WEBHOOK_SECRET) return Response.json({ok:false, error:"Missing BOT_TOKEN or WEBHOOK_SECRET"}, {status:500});
      const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/setWebhook`, {
        method:"POST", headers:{"content-type":"application/json"},
        body:JSON.stringify({url:`${url.origin}/telegram`, secret_token:env.WEBHOOK_SECRET, allowed_updates:["message"]})
      });
      const data = await r.json();
      return Response.json(data, {status:r.ok && data.ok ? 200 : 502});
    }
    if (request.method !== "POST" || url.pathname !== "/telegram") return new Response("Not found", {status:404});
    if (!env.BOT_TOKEN || !env.WEBHOOK_SECRET) return new Response("Missing secrets", {status:500});
    if (request.headers.get("X-Telegram-Bot-Api-Secret-Token") !== env.WEBHOOK_SECRET) return new Response("Forbidden", {status:403});
    const update = await request.json();
    if (update.message) await handle(env, update.message);
    return Response.json({ok:true});
  }
};
