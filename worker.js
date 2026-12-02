const REASONS = {
  scam: "Мошенничество / фишинг",
  spam: "Спам / навязчивая реклама",
  threats: "Угрозы / запугивание",
  personal_data: "Публикация персональных данных",
  impersonation: "Возможная выдача себя за другое лицо"
};

const RULES = [
  {key:"scam", label:REASONS.scam, patterns:[/гарантированн.{0,20}(доход|прибыл|заработ)/i,/удвою|верну в\s*2\s*раза/i,/seed\s*phrase|приватн\w* ключ/i,/перевед\w*.{0,35}(верн|получишь|удво)/i,/введи.{0,25}(код|парол|данн)/i,/подтверд\w*.{0,25}(кошел|аккаунт|карт)/i,/http[^\s]+/i]},
  {key:"spam", label:REASONS.spam, patterns:[/подпишись|подписывайся/i,/розыгрыш|конкурс.{0,30}приз/i,/заработок без (вложений|опыта)/i,/переходи по ссылке|жми на ссылку/i,/купить подписчиков|накрутка/i,/\bреферал\w*\b/i]},
  {key:"threats", label:REASONS.threats, patterns:[/я тебя (найду|убью|сломаю)/i,/убью|убить|расправ\w*/i,/солью (твои )?(данные|адрес)/i,/угрож\w*/i,/знаю где ты жив[её]шь/i]},
  {key:"personal_data", label:REASONS.personal_data, patterns:[/паспорт\w*.{0,30}\b\d{4}\s?\d{6}\b/i,/номер телефона.{0,15}\+?\d[\d\s()-]{8,}/i,/домашний адрес|место проживания/i,/банковск\w* карт\w*.{0,20}\b\d{12,19}\b/i]},
  {key:"impersonation", label:REASONS.impersonation, patterns:[/официальн\w* поддержк/i,/я администратор.{0,30}(дай|пришли|отправь)/i,/служба безопасност\w*.{0,40}(код|парол)/i]}
];

const esc = v => String(v ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
async function api(env, method, payload) {
  const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(payload)});
  const data = await r.json();
  if (!r.ok || !data.ok) throw new Error(data.description || `Telegram API ${r.status}`);
  return data;
}
async function send(env, chatId, text, extra={}) {
  return api(env,"sendMessage",{chat_id:chatId,text,parse_mode:"HTML",disable_web_page_preview:true,...extra});
}
async function ensureSchema(env) {
  if (!env.DB) return;
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id TEXT NOT NULL, target TEXT NOT NULL, reason TEXT NOT NULL, evidence TEXT NOT NULL, source_text TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS flows (chat_id TEXT PRIMARY KEY, step TEXT NOT NULL, payload TEXT NOT NULL, updated_at TEXT NOT NULL)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS bot_owners (user_id TEXT PRIMARY KEY, created_at TEXT NOT NULL)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS monitored_chats (chat_id TEXT PRIMARY KEY, title TEXT NOT NULL, type TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS scan_events (id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id TEXT NOT NULL, message_id TEXT NOT NULL, reason TEXT NOT NULL, text TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(chat_id,message_id))").run();
}
async function notifyOwners(env, message) {
  if (!env.DB) return;
  const rows = await env.DB.prepare("SELECT user_id FROM bot_owners").all();
  for (const row of rows.results || []) {
    try { await send(env,row.user_id,message); } catch {}
  }
}
function getText(m) { return m.text || m.caption || ""; }
function analyze(text) {
  const value = String(text || "").trim();
  if (!value) return [];
  const findings = [];
  for (const rule of RULES) {
    const matched = rule.patterns.filter(p => p.test(value));
    if (!matched.length) continue;
    // URL alone is not enough to call a message spam or fraud.
    if (rule.key === "scam" && matched.length === 1 && /http/i.test(value) && value.length < 100) continue;
    findings.push({key:rule.key,label:rule.label,signals:matched.length});
  }
  return findings;
}
async function saveEvent(env, chat, message, findings, text) {
  if (!env.DB || !findings.length) return;
  const reason = findings.map(x=>x.label).join("; ");
  await env.DB.prepare("INSERT OR IGNORE INTO scan_events (chat_id,message_id,reason,text,created_at) VALUES (?,?,?,?,?)")
    .bind(String(chat.id),String(message.message_id),reason,text.slice(0,12000),new Date().toISOString()).run();
}
async function saveDraft(env, chatId, target, reason, evidence, sourceText="") {
  if (!env.DB) return false;
  await env.DB.prepare("INSERT INTO reports (chat_id,target,reason,evidence,source_text,created_at) VALUES (?,?,?,?,?,?)")
    .bind(String(chatId),target,reason,evidence,sourceText.slice(0,12000),new Date().toISOString()).run();
  return true;
}
async function flowGet(env,id) {
  const row=await env.DB.prepare("SELECT step,payload FROM flows WHERE chat_id=?").bind(String(id)).first();
  if(!row)return null; try{return {step:row.step,payload:JSON.parse(row.payload)};}catch{return null;}
}
async function flowSet(env,id,step,payload) {
  await env.DB.prepare("INSERT INTO flows(chat_id,step,payload,updated_at) VALUES(?,?,?,?) ON CONFLICT(chat_id) DO UPDATE SET step=excluded.step,payload=excluded.payload,updated_at=excluded.updated_at")
    .bind(String(id),step,JSON.stringify(payload),new Date().toISOString()).run();
}
async function flowClear(env,id) { await env.DB.prepare("DELETE FROM flows WHERE chat_id=?").bind(String(id)).run(); }

async function registerChat(env, chat) {
  if (!env.DB || !chat || !["group","supergroup","channel"].includes(chat.type)) return;
  await env.DB.prepare("INSERT INTO monitored_chats(chat_id,title,type,active,updated_at) VALUES(?,?,?,1,?) ON CONFLICT(chat_id) DO UPDATE SET title=excluded.title,type=excluded.type,active=1,updated_at=excluded.updated_at")
    .bind(String(chat.id),chat.title || chat.username || String(chat.id),chat.type,new Date().toISOString()).run();
}
async function monitorMessage(env, message) {
  const chat=message.chat;
  await registerChat(env,chat);
  const text=getText(message);
  if (!text.trim()) return;
  const findings=analyze(text);
  if (!findings.length) return;
  await saveEvent(env,chat,message,findings,text);
  const link = chat.username ? `https://t.me/${chat.username}/${message.message_id}` : null;
  const reason=findings.map(x=>x.label).join(", ");
  const alert="<b>Обнаружено сообщение для проверки</b>\n"+
    "Чат: "+esc(chat.title || chat.username || chat.id)+"\n"+
    "Причина: "+esc(reason)+"\n"+
    "Сообщение: "+esc(text.slice(0,1200))+
    (link ? "\nСсылка: "+esc(link) : "")+
    "\n\nЭто автоматическая предварительная оценка — проверь контекст вручную.";
  await notifyOwners(env,alert);
}
async function onMembership(env, update) {
  const event=update.my_chat_member;
  if(!event)return;
  const chat=event.chat;
  const status=event.new_chat_member?.status;
  if(["left","kicked"].includes(status)) {
    if(env.DB) await env.DB.prepare("UPDATE monitored_chats SET active=0,updated_at=? WHERE chat_id=?").bind(new Date().toISOString(),String(chat.id)).run();
    await notifyOwners(env,"<b>Бот потерял доступ к чату</b>\n"+esc(chat.title || chat.username || chat.id)+"\nTelegram сообщил, что бот удалён из чата или лишён доступа. Это не доказывает, что сам чат удалён.");
  } else if(["member","administrator"].includes(status)) {
    await registerChat(env,chat);
    await notifyOwners(env,"Бот добавлен в чат и начал отслеживать новые сообщения: "+esc(chat.title || chat.username || chat.id));
  }
}

function decodeHtml(s) {
  return String(s).replace(/&amp;/g,"&").replace(/&quot;/g,'"').replace(/&#39;|&#x27;/gi,"'").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&nbsp;/g," ");
}
function htmlText(s) {
  return decodeHtml(String(s).replace(/<br\s*\/?\s*>/gi,"\n").replace(/<\/(p|div|blockquote)>/gi,"\n").replace(/<[^>]*>/g," ")).replace(/[ \t]+/g," ").replace(/\n\s+/g,"\n").trim();
}
function extractPublicPosts(html) {
  const blocks = [...html.matchAll(/<div\b(?=[^>]*class=["'][^"']*tgme_widget_message_wrap[^"']*["'])[^>]*>[\s\S]*?(?=<div\b(?=[^>]*class=["'][^"']*tgme_widget_message_wrap[^"']*["'])|<\/section>|$)/gi)].map(x=>x[0]);
  const posts = [];
  for (const block of blocks) {
    const post = block.match(/\bdata-post=["']([^"']+)["']/i)?.[1]
      || block.match(/href=["']https?:\/\/t\.me\/([a-zA-Z0-9_]+\/\d+)["']/i)?.[1];
    const raw = [...block.matchAll(/<div\b(?=[^>]*class=["'][^"']*tgme_widget_message_text[^"']*["'])[^>]*>([\s\S]*?)<\/div>/gi)]
      .map(x=>htmlText(x[1])).filter(Boolean).join("\n");
    if (post && raw) posts.push({post,text:raw});
  }
  return posts;
}
async function scanPublicChannel(input) {
  let value = String(input || "").trim().replace(/^https?:\/\/(www\.)?t\.me\//i,"").replace(/^@/,"");
  value = value.split(/[?#]/)[0].replace(/^s\//i,"").replace(/\/+$/,"");
  const name = value.split("/")[0];
  if (!/^[a-zA-Z0-9_]{5,32}$/.test(name)) throw new Error("Нужен публичный @username или ссылка вида https://t.me/username.");
  const all = new Map();
  let before = "";
  let checkedPages = 0;
  for (let page=0; page<10; page++) {
    const url = "https://t.me/s/"+encodeURIComponent(name)+(before ? "?before="+encodeURIComponent(before) : "");
    const res = await fetch(url,{headers:{"user-agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124 Safari/537.36","accept":"text/html,application/xhtml+xml"}});
    if (!res.ok) {
      if (page===0) throw new Error("Telegram вернул HTTP "+res.status+" для публичной страницы. Проверь username и открывается ли страница без входа.");
      break;
    }
    const html = await res.text();
    checkedPages++;
    const posts = extractPublicPosts(html);
    if (!posts.length) {
      if (page===0) {
        const title = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1];
        const pageTitle = title ? htmlText(title) : "";
        throw new Error("Telegram открыл @"+name+", но не отдал публикации в формате публичной веб-ленты"+(pageTitle ? " («"+pageTitle.slice(0,100)+"»)":"")+". Если это группа, приложение Telegram может показывать предпросмотр, а веб-страница не отдаёт историю — тогда этим способом её получить нельзя.");
      }
      break;
    }
    for (const post of posts) all.set(post.post,post);
    const ids = posts.map(p=>Number(p.post.split("/").pop())).filter(Number.isFinite);
    const oldest = ids.length ? Math.min(...ids) : 0;
    if (!oldest || posts.length < 20 || oldest===Number(before)) break;
    before = String(oldest);
  }
  const posts = [...all.values()].sort((a,b)=>Number(a.post.split("/").pop())-Number(b.post.split("/").pop()));
  if (!posts.length) throw new Error("В публичной веб-ленте @"+name+" не найдено текстовых публикаций.");
  return {name,posts,checkedPages};
}
async function runPublicScan(env, userId, target) {
  const {name,posts} = await scanPublicChannel(target);
  const findings = [];
  for (const post of posts) {
    const matches = analyze(post.text);
    if (!matches.length) continue;
    const reason = matches.map(x=>x.label).join("; ");
    const messageId = post.post.split("/").pop();
    if (env.DB) await env.DB.prepare("INSERT OR IGNORE INTO scan_events(chat_id,message_id,reason,text,created_at) VALUES(?,?,?,?,?)")
      .bind("@"+name,String(messageId),reason,post.text.slice(0,12000),new Date().toISOString()).run();
    findings.push({post:post.post,text:post.text,reason});
  }
  let out = "<b>Проверка публичного канала @"+esc(name)+"</b>\nПроверено публикаций: <b>"+posts.length+"</b>\nНайдено сообщений для ручной проверки: <b>"+findings.length+"</b>";
  for (const x of findings.slice(0,8)) out += "\n\n<b>"+esc(x.reason)+"</b>\n"+esc(x.text.slice(0,500))+"\nhttps://t.me/"+esc(x.post);
  if (findings.length > 8) out += "\n\nЕщё совпадений: "+(findings.length-8)+" (сохранены в истории).";
  out += "\n\nПроверена доступная публичная веб-лента (до 200 последних текстовых публикаций, если Telegram отдаёт пагинацию). Это поиск признаков по правилам, не полный архив и не окончательный вывод о нарушении.";
  await send(env,userId,out);
}

async function handle(env,m) {
  const id=m.chat.id, text=getText(m).trim(), cmd=text.split(/\s+/)[0].split("@")[0].toLowerCase();
  if(cmd==="/start" || cmd==="/help") {
    if(m.chat.type==="private" && env.DB) await env.DB.prepare("INSERT OR IGNORE INTO bot_owners(user_id,created_at) VALUES(?,?)").bind(String(m.from.id),new Date().toISOString()).run();
    await send(env,id,
      "<b>Бот мониторинга Telegram</b>\n\n"+
      "Добавь меня в группу или канал (в канале — администратором). Я буду проверять каждое новое текстовое сообщение и присылать владельцу бота найденные признаки.\n\n"+
      "/history — последние найденные случаи\n/stats — статистика мониторинга\n/scan @username — проверка доступной публичной ленты канала\n"+
      "В группах для получения всех сообщений отключи Privacy Mode через BotFather или выдай боту права администратора.\n\n"+
      "Анализ эвристический, не полноценный ИИ: возможны пропуски и ложные срабатывания. Старую историю Telegram бот получить не может. Жалобы автоматически не отправляются."
    ); return;
  }
  if(cmd==="/stats") {
    if(!env.DB){await send(env,id,"База данных не подключена.");return;}
    const chats=await env.DB.prepare("SELECT COUNT(*) n FROM monitored_chats WHERE active=1").first();
    const events=await env.DB.prepare("SELECT COUNT(*) n FROM scan_events").first();
    await send(env,id,"Активных чатов: <b>"+(chats?.n||0)+"</b>\nНайдено сообщений для проверки: <b>"+(events?.n||0)+"</b>");return;
  }
  if(cmd==="/history") {
    if(!env.DB){await send(env,id,"База данных не подключена.");return;}
    const rows=await env.DB.prepare("SELECT chat_id,message_id,reason,created_at FROM scan_events ORDER BY id DESC LIMIT 10").all();
    if(!rows.results?.length){await send(env,id,"Подозрительных сообщений пока не найдено.");return;}
    await send(env,id,"<b>Последние найденные сообщения</b>\n"+rows.results.map(x=>"Чат "+esc(x.chat_id)+" • сообщение "+esc(x.message_id)+"\n"+esc(x.reason)+" • "+esc(x.created_at)).join("\n\n"));return;
  }
  if(cmd==="/scan") {
    const target=text.split(/\s+/)[1];
    if(!target){await send(env,id,"Использование: /scan @username\nРаботает с публичными каналами, без добавления бота.");return;}
    await send(env,id,"Проверяю доступную публичную ленту @"+esc(target.replace(/^@/,""))+"…");
    try { await runPublicScan(env,id,target); } catch(e) { await send(env,id,"Не удалось выполнить проверку: "+esc(e.message)); }
    return;
  }
  if(cmd==="/cancel"){await flowClear(env,id);await send(env,id,"Отменено.");return;}
  if(cmd==="/new"){await flowSet(env,id,"target",{});await send(env,id,"Пришли @username или ссылку на объект.");return;}
  const flow=await flowGet(env,id);
  if(flow && text) {
    if(flow.step==="target"){flow.payload.target=text.slice(0,500);await flowSet(env,id,"reason",flow.payload);await send(env,id,"Укажи причину: scam, spam, threats, personal_data, impersonation.");return;}
    if(flow.step==="reason"){const rule=RULES.find(x=>x.key===text.toLowerCase());if(!rule){await send(env,id,"Неизвестная причина. Выбери: scam, spam, threats, personal_data, impersonation.");return;}flow.payload.reason=rule.label;await flowSet(env,id,"evidence",flow.payload);await send(env,id,"Пришли ссылку или доказательства.");return;}
    if(flow.step==="evidence"){await saveDraft(env,id,flow.payload.target,flow.payload.reason,text);await flowClear(env,id);await send(env,id,"Черновик сохранён.");return;}
  }
  if(text && !text.startsWith("/")) {
    const findings=analyze(text);
    await send(env,id,"<b>Результат проверки</b>\n"+(findings.length?findings.map(x=>"• "+esc(x.label)).join("\n"):"Явных признаков по встроенным правилам не обнаружено.")+"\n\nПроверка предварительная; контекст важен.");
  }
}
async function handleUpdate(env, update) {
  if(update.my_chat_member){await onMembership(env,update);return;}
  const m=update.message || update.channel_post || update.edited_message || update.edited_channel_post;
  if(!m)return;
  if(m.chat.type==="private") {await handle(env,m);return;}
  await monitorMessage(env,m);
}
export default {
  async fetch(request,env) {
    const url=new URL(request.url);
    if(request.method==="GET" && url.pathname==="/")return Response.json({status:"ok",service:"telegram-report-bot"});
    if(request.method==="GET" && url.pathname==="/setup") {
      if(!env.BOT_TOKEN || !env.WEBHOOK_SECRET)return Response.json({ok:false,error:"Missing secrets"},{status:500});
      await ensureSchema(env);
      const r=await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/setWebhook`,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({url:`${url.origin}/telegram`,secret_token:env.WEBHOOK_SECRET,allowed_updates:["message","channel_post","edited_message","edited_channel_post","my_chat_member"]})});
      const data=await r.json();return Response.json(data,{status:r.ok&&data.ok?200:502});
    }
    if(request.method!=="POST" || url.pathname!=="/telegram")return new Response("Not found",{status:404});
    if(!env.BOT_TOKEN || !env.WEBHOOK_SECRET)return new Response("Missing secrets",{status:500});
    if(request.headers.get("X-Telegram-Bot-Api-Secret-Token")!==env.WEBHOOK_SECRET)return new Response("Forbidden",{status:403});
    await ensureSchema(env);
    const update=await request.json();
    try { await handleUpdate(env,update); } catch(e) { console.error("update failed",e); }
    return Response.json({ok:true});
  }
};
