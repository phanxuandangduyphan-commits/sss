// ============================================================================
//  PXDDUY.GTC - Cloudflare Worker: API key + quản trị viên  (bản đầy đủ)
// ----------------------------------------------------------------------------
//  CÀI ĐẶT:
//   1) Workers & Pages -> Create Worker -> dán toàn bộ file này -> Deploy
//   2) Storage & Databases -> KV -> Create namespace
//   3) Worker -> Settings -> Bindings -> Add -> KV namespace
//        Variable name:  KEYS   (viết hoa, đúng như vậy)  -> Deploy
//   4) (Nên làm) Settings -> Variables and Secrets -> thêm Secret:
//        ADMIN_PASS    mật khẩu admin mặc định (mặc định trong mã: pxdduydz211)
//        TOKEN_SECRET  chuỗi ngẫu nhiên dài, dùng ký phiên admin
//      (Tùy chọn) ADMIN_USER = tên admin mặc định, ALLOWED_ORIGIN = https://ten-mien-cua-ban
//
//  TÍNH NĂNG:
//   - Kích hoạt key theo thiết bị, giới hạn số thiết bị / key, hạn dùng tính từ lần dùng đầu
//   - Tạo key hàng loạt dạng KEY-XXXX-XXXX-XXXX-XXXX hoặc tự đặt tên key
//   - Khóa / mở key, gia hạn key, reset thiết bị, xóa key, dọn key hết hạn
//   - Lấy rương từ nhóm Telegram ở phía Worker (action "chests"): 1 bot phục vụ nhiều thiết bị, không lộ token
//   - Nhiều tài khoản admin (mật khẩu băm SHA-256 + salt), chống dò mật khẩu theo IP
// ============================================================================

// Token bot Telegram dùng để đọc tin nhóm (chạy phía máy chủ, không lộ ra web).
// Nên đặt thành Secret BOT_TOKEN trong Settings của Worker rồi xóa dòng dưới.
const DEFAULT_BOT_TOKEN = "9100679145:AAHmY6IboGDVzmXYzbQfmD1GvgpW4ljvjOY";
const CHEST_TTL_MS = 2000;       // gộp các yêu cầu lấy rương trong 2 giây thành 1 lần gọi Telegram
const USER_TOKEN_MIN = 10;       // phiên người dùng, trang tự gia hạn mỗi 5 phút

const DEFAULT_USER = "admin";
const DEFAULT_PASS = ""; // Configure ADMIN_PASS as a Cloudflare Worker Secret.
const TOKEN_HOURS = 12;          // phiên admin
const MAX_FAILS = 8;             // sai mật khẩu quá số lần này -> khóa IP
const LOCK_SEC = 900;            // thời gian khóa IP (giây)
const MAX_MINUTES = 1440000;     // 1000 ngày
const MAX_DEVICES = 100000;

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Max-Age": "86400",
};
const json = (o, s = 200) =>
  new Response(JSON.stringify(o), {
    status: s,
    headers: { ...CORS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
  });

/* ---------------------------- mật mã / token ---------------------------- */
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
function safeEq(a, b) {
  a = String(a); b = String(b);
  let r = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return r === 0;
}
async function hmac(secret, data) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
}
const b64 = (s) => btoa(unescape(encodeURIComponent(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64 = (s) => decodeURIComponent(escape(atob(s.replace(/-/g, "+").replace(/_/g, "/"))));

const defUser = (env) => env.ADMIN_USER || DEFAULT_USER;
const defPass = (env) => env.ADMIN_PASS || DEFAULT_PASS;
const secretOf = (env) => env.TOKEN_SECRET || defPass(env) + "::pxdduy-token";

async function makeToken(env, user) {
  const body = b64(JSON.stringify({ u: user, exp: Date.now() + TOKEN_HOURS * 3600e3 }));
  return body + "." + (await hmac(secretOf(env), body));
}
async function verifyToken(env, token) {
  try {
    const [body, sig] = String(token || "").split(".");
    if (!body || !sig || !safeEq(sig, await hmac(secretOf(env), body))) return null;
    const p = JSON.parse(unb64(body));
    return p.exp > Date.now() && !p.t ? p : null;
  } catch (e) { return null; }
}
async function makeUserToken(env, key, dev, exp) {
  const body = b64(JSON.stringify({ t: "u", k: key, d: dev, exp }));
  return body + "." + (await hmac(secretOf(env), body));
}
async function verifyUserToken(env, token) {
  try {
    const [body, sig] = String(token || "").split(".");
    if (!body || !sig || !safeEq(sig, await hmac(secretOf(env), body))) return null;
    const p = JSON.parse(unb64(body));
    return p.t === "u" && p.exp > Date.now() ? p : null;
  } catch (e) { return null; }
}
async function checkLogin(env, user, pass) {
  user = String(user || "").trim(); pass = String(pass || "");
  if (!user || !pass) return false;
  if (safeEq(user, defUser(env)) && safeEq(pass, defPass(env))) return true;
  const rec = await env.KEYS.get("admin:" + user.toLowerCase(), "json");
  return !!rec && safeEq(await sha256(rec.salt + pass), rec.hash);
}

/* ---------------------------- chống dò mật khẩu ---------------------------- */
const fails = async (env, ip) => parseInt(await env.KEYS.get("rl:" + ip)) || 0;
async function addFail(env, ip) {
  const n = (await fails(env, ip)) + 1;
  await env.KEYS.put("rl:" + ip, String(n), { expirationTtl: LOCK_SEC });
  return n;
}


/* ---------------------------- Telegram ---------------------------- */
const botToken = (env) => env.BOT_TOKEN || DEFAULT_BOT_TOKEN;
const ALLOWED = JSON.stringify(["message", "channel_post"]);
async function tgApi(token, method, params) {
  const r = await fetch(`https://api.telegram.org/bot${token}/${method}?` + new URLSearchParams(params || {}).toString());
  const d = await r.json();
  if (!d.ok) {
    let m = d.description || "Lỗi Telegram";
    if (d.error_code === 401) m = "Token bot sai hoặc đã bị thu hồi.";
    else if (d.error_code === 409 && /webhook/i.test(m)) m = "Bot đang gắn webhook nên không đọc được tin. Vào quản trị → Bot Telegram → Gỡ webhook.";
    const e = new Error(m); e.code = d.error_code; throw e;
  }
  return d.result;
}
function slim(m) {
  if (!m) return null;
  const text = m.text || m.caption;
  if (!text) return null;
  const ents = (m.entities || m.caption_entities || []).filter((e) => e.type === "url" || e.type === "text_link")
    .map((e) => ({ type: e.type, offset: e.offset, length: e.length, url: e.url }));
  const o = { message_id: m.message_id, date: m.date, chat: { id: m.chat && m.chat.id }, text: String(text).slice(0, 2000), entities: ents };
  if (m.message_thread_id) o.message_thread_id = m.message_thread_id;
  return o;
}
let memo = { t: 0, data: null, p: null, bot: "" };
const TG_BUFFER_KEY = "tg:buffer:v2";
const TG_CURSOR_KEY = "tg:cursor:v2";

async function getChests(env) {
  if (!env.BOT_TOKEN) throw new Error("Chưa cấu hình Secret BOT_TOKEN trong Cloudflare Worker.");
  if (!env.KEYS) throw new Error("Chưa gắn KV namespace KEYS.");
  if (memo.data && Date.now() - memo.t < CHEST_TTL_MS) return memo.data;
  if (memo.p) return memo.p;

  memo.p = (async () => {
    const tok = botToken(env);
    if (!memo.bot) {
      const me = await tgApi(tok, "getMe");
      memo.bot = "@" + (me.username || "telegram-bot");
    }

    // Dùng offset tăng dần được lưu trong KV. Không dùng offset âm vì Telegram
    // sẽ bỏ các update cũ và các lần kiểm tra trạng thái có thể làm mất tin.
    let cursor = parseInt(await env.KEYS.get(TG_CURSOR_KEY), 10);
    if (!Number.isFinite(cursor) || cursor < 0) cursor = 0;

    const res = await tgApi(tok, "getUpdates", {
      offset: String(cursor),
      timeout: "0",
      allowed_updates: ALLOWED
    });

    let buffer = await env.KEYS.get(TG_BUFFER_KEY, "json");
    if (!Array.isArray(buffer)) buffer = [];
    const known = new Set(buffer.map(x => String(x.update_id)));
    let nextCursor = cursor;

    for (const u of res) {
      if (Number.isFinite(u.update_id)) nextCursor = Math.max(nextCursor, u.update_id + 1);
      const raw = u.message || u.channel_post;
      const msg = slim(raw);
      if (!msg) continue;
      if (env.CHAT_ID && String(msg.chat.id) !== String(env.CHAT_ID)) continue;
      if (known.has(String(u.update_id))) continue;
      known.add(String(u.update_id));
      buffer.push({ update_id: u.update_id, ...msg });
    }

    // Giữ lịch sử ngắn để mọi thiết bị cùng nhận được dữ liệu; client tự chống trùng.
    buffer.sort((a, b) => (a.date - b.date) || (a.message_id - b.message_id));
    if (buffer.length > 300) buffer = buffer.slice(-300);

    // Lưu buffer trước cursor: nếu request bị ngắt, lần sau có thể nhận lại update
    // và bộ lọc update_id sẽ loại trùng thay vì làm rơi dữ liệu.
    await env.KEYS.put(TG_BUFFER_KEY, JSON.stringify(buffer), { expirationTtl: 86400 });
    if (nextCursor > cursor) {
      await env.KEYS.put(TG_CURSOR_KEY, String(nextCursor), { expirationTtl: 7 * 86400 });
    }

    const updates = buffer.map(({ update_id, ...m }) => m);
    memo.data = { updates, bot: memo.bot };
    memo.t = Date.now();
    return memo.data;
  })();

  try {
    return await memo.p;
  } finally {
    memo.p = null;
  }
}

/* ---------------------------- tiện ích ---------------------------- */
const CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";   // bỏ I, O, 0, 1 cho dễ đọc
function rnd(n) {
  const a = crypto.getRandomValues(new Uint8Array(n));
  return [...a].map((x) => CHARS[x % CHARS.length]).join("");
}
const normKey = (k) => String(k || "").trim().toUpperCase().slice(0, 60);
const clamp = (v, lo, hi, def) => { v = parseInt(v); return Math.max(lo, Math.min(hi, isNaN(v) ? def : v)); };
const devicesOf = (r) => r.devices || (r.usedBy ? [r.usedBy] : []);

async function listAll(env, prefix) {
  const names = []; let cursor;
  do {
    const r = await env.KEYS.list({ prefix, cursor });
    r.keys.forEach((k) => names.push(k.name));
    cursor = r.list_complete ? null : r.cursor;
  } while (cursor);
  return names;
}

/* ============================== HANDLER ============================== */
export default {
  async fetch(req, env) {
    CORS["Access-Control-Allow-Origin"] = env.ALLOWED_ORIGIN || "*";
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (req.method !== "POST") return json({ ok: true, service: "pxdduy-key-api", time: Date.now() });
    if (!env.KEYS) return json({ ok: false, message: "Chưa gắn KV namespace tên KEYS cho Worker." }, 500);

    try {
      let b;
      try { b = await req.json(); } catch (e) { return json({ ok: false, message: "Dữ liệu không hợp lệ." }, 400); }
      if (!b || typeof b !== "object") return json({ ok: false, message: "Dữ liệu không hợp lệ." }, 400);
      const action = b.action || "activate";
      const ip = req.headers.get("CF-Connecting-IP") || "0";

      /* ---------- người dùng: kích hoạt / kiểm tra key ---------- */
      if (action === "activate") {
        const k = normKey(b.key), dev = String(b.deviceId || "").slice(0, 120);
        if (!k) return json({ ok: false, message: "Vui lòng nhập mã key." });
        if (!dev) return json({ ok: false, message: "Thiếu mã thiết bị." });
        const rec = await env.KEYS.get("key:" + k, "json");
        if (!rec) return json({ ok: false, message: "Key không tồn tại." });
        if (rec.disabled) return json({ ok: false, message: "Key đã bị khóa." });
        const now = Date.now();
        const devs = devicesOf(rec), max = rec.maxDevices || 1;
        if (!devs.includes(dev)) {
          if (devs.length >= max) return json({ ok: false, message: `Key đã đủ ${max} thiết bị.` });
          if (rec.expiresAt && now >= rec.expiresAt) return json({ ok: false, message: "Key đã hết hạn." });
          devs.push(dev);
          if (!rec.expiresAt) { rec.usedAt = now; rec.expiresAt = now + rec.minutes * 60000; }   // hạn tính từ lần kích hoạt đầu, dùng chung
          rec.devices = devs; delete rec.usedBy;
          await env.KEYS.put("key:" + k, JSON.stringify(rec));
        }
        if (now >= rec.expiresAt) return json({ ok: false, message: "Key đã hết hạn." });
        const tok = await makeUserToken(env, k, dev, Math.min(rec.expiresAt, now + USER_TOKEN_MIN * 60000));
        return json({ ok: true, expiresAt: rec.expiresAt, minutes: rec.minutes, maxDevices: max, deviceCount: devs.length, serverTime: now, token: tok });
      }

      /* ---------- người dùng: lấy rương mới từ nhóm Telegram ---------- */
      if (action === "chests") {
        if (!(await verifyUserToken(env, b.token))) return json({ ok: false, code: "auth", message: "Phiên hết hạn, đang xác thực lại..." }, 401);
        try {
          const r = await getChests(env);
          return json({ ok: true, updates: r.updates, bot: r.bot, serverTime: Date.now() });
        } catch (e) { return json({ ok: false, message: e && e.message ? e.message : "Lỗi Telegram" }, 502); }
      }

      /* ---------- quản trị: đăng nhập ---------- */
      if (action === "admin_login") {
        if ((await fails(env, ip)) >= MAX_FAILS) return json({ ok: false, message: "Sai quá nhiều lần. Thử lại sau 15 phút." }, 429);
        if (!(await checkLogin(env, b.user, b.pass))) {
          const n = await addFail(env, ip);
          return json({ ok: false, message: n >= MAX_FAILS ? "Sai quá nhiều lần. Thử lại sau 15 phút." : "Sai tài khoản hoặc mật khẩu." }, 401);
        }
        if (await fails(env, ip)) await env.KEYS.delete("rl:" + ip);
        return json({ ok: true, token: await makeToken(env, String(b.user).trim()) });
      }

      /* ---------- các lệnh còn lại cần token admin ---------- */
      const me = await verifyToken(env, b.token);
      if (!me) return json({ ok: false, code: "auth", message: "Phiên quản trị hết hạn, đăng nhập lại." }, 401);

      if (action === "admin_create") {
        const minutes = clamp(b.minutes, 1, MAX_MINUTES, 60);
        const maxDevices = clamp(b.maxDevices, 1, MAX_DEVICES, 1);
        const note = String(b.note || "").slice(0, 80);
        const base = { minutes, maxDevices, devices: [], note, createdAt: Date.now(), createdBy: me.u };
        const custom = String(b.name || "").trim().toUpperCase().replace(/\s+/g, "-");     // tên key tự đặt
        if (custom) {
          if (!/^[A-Z0-9][A-Z0-9_-]{2,39}$/.test(custom)) return json({ ok: false, message: "Tên key 3-40 ký tự: A-Z, 0-9, dấu - hoặc _" });
          if (await env.KEYS.get("key:" + custom)) return json({ ok: false, message: "Tên key này đã tồn tại." });
          await env.KEYS.put("key:" + custom, JSON.stringify(base));
          return json({ ok: true, keys: [custom], minutes, maxDevices });
        }
        const count = clamp(b.count, 1, 100, 1);
        const prefix = (String(b.prefix || "KEY").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8)) || "KEY";
        const keys = [];
        for (let i = 0; i < count; i++) {
          let k;
          do { k = `${prefix}-${rnd(4)}-${rnd(4)}-${rnd(4)}-${rnd(4)}`; } while (await env.KEYS.get("key:" + k));
          await env.KEYS.put("key:" + k, JSON.stringify(base));
          keys.push(k);
        }
        return json({ ok: true, keys, minutes, maxDevices });
      }

      if (action === "admin_list") {
        const names = await listAll(env, "key:");
        const out = [];
        for (let i = 0; i < names.length; i += 50) {
          const part = await Promise.all(names.slice(i, i + 50).map((n) => env.KEYS.get(n, "json")));
          part.forEach((r, j) => {
            if (!r) return;
            const { devices, usedBy, ...rest } = r;
            out.push({ key: names[i + j].slice(4), ...rest, maxDevices: r.maxDevices || 1, deviceCount: devicesOf(r).length });
          });
        }
        out.sort((x, y) => (y.createdAt || 0) - (x.createdAt || 0));
        return json({ ok: true, keys: out, serverTime: Date.now() });
      }

      if (action === "admin_update") {           // khóa/mở, gia hạn, đổi số thiết bị, ghi chú
        const k = "key:" + normKey(b.key), rec = await env.KEYS.get(k, "json");
        if (!rec) return json({ ok: false, message: "Key không tồn tại." });
        if (b.disabled !== undefined) rec.disabled = !!b.disabled;
        if (b.addMinutes) {
          const m = parseInt(b.addMinutes) || 0;
          rec.minutes = Math.max(1, Math.min(MAX_MINUTES, rec.minutes + m));
          if (rec.expiresAt) rec.expiresAt += m * 60000;
        }
        if (b.maxDevices) rec.maxDevices = clamp(b.maxDevices, 1, MAX_DEVICES, rec.maxDevices || 1);
        if (b.note !== undefined) rec.note = String(b.note).slice(0, 80);
        await env.KEYS.put(k, JSON.stringify(rec));
        return json({ ok: true });
      }

      if (action === "admin_delete") {
        await env.KEYS.delete("key:" + normKey(b.key));
        return json({ ok: true });
      }

      if (action === "admin_reset") {            // gỡ toàn bộ thiết bị đã dùng key, tính lại hạn từ đầu
        const k = "key:" + normKey(b.key), rec = await env.KEYS.get(k, "json");
        if (!rec) return json({ ok: false, message: "Key không tồn tại." });
        delete rec.usedBy; delete rec.usedAt; delete rec.expiresAt; rec.devices = [];
        await env.KEYS.put(k, JSON.stringify(rec));
        return json({ ok: true });
      }

      if (action === "admin_purge") {            // xóa mọi key đã hết hạn
        const names = await listAll(env, "key:"), now = Date.now();
        let n = 0;
        for (let i = 0; i < names.length; i += 50) {
          const part = await Promise.all(names.slice(i, i + 50).map((x) => env.KEYS.get(x, "json")));
          for (let j = 0; j < part.length; j++) {
            const r = part[j];
            if (r && r.expiresAt && r.expiresAt < now) { await env.KEYS.delete(names[i + j]); n++; }
          }
        }
        return json({ ok: true, deleted: n });
      }

      /* ---------- chẩn đoán bot Telegram ---------- */
      if (action === "admin_tg_status") {
        const tok = botToken(env), out = { ok: true };
        try {
          const me = await tgApi(tok, "getMe");
          out.bot = { username: me.username, name: me.first_name, canReadAll: !!me.can_read_all_group_messages };
        } catch (e) { return json({ ok: false, message: "Không gọi được bot: " + e.message }); }
        try {
          const wh = await tgApi(tok, "getWebhookInfo");
          out.webhook = { url: wh.url || "", pending: wh.pending_update_count || 0, lastError: wh.last_error_message || "" };
        } catch (e) {}
        try {
          const saved = await env.KEYS.get(TG_BUFFER_KEY, "json");
          out.recent = (Array.isArray(saved) ? saved : []).slice(-8).map((m) => ({
            chat: String((m.chat && m.chat.id) || ""),
            from: "",
            isBot: false,
            text: String(m.text || "").replace(/\\s+/g, " ").slice(0, 100),
            date: m.date || 0,
          }));
        } catch (e) { out.recentError = e.message; }
        return json(out);
      }
      if (action === "admin_tg_fix") {
        try { await tgApi(botToken(env), "deleteWebhook", { drop_pending_updates: "false" }); return json({ ok: true }); }
        catch (e) { return json({ ok: false, message: e.message }); }
      }

      /* ---------- quản lý tài khoản admin ---------- */
      if (action === "admin_add") {
        const u = String(b.user || "").trim().toLowerCase(), p = String(b.pass || "");
        if (!/^[a-z0-9_.-]{3,30}$/.test(u)) return json({ ok: false, message: "Tên đăng nhập 3-30 ký tự a-z, 0-9, _ . -" });
        if (p.length < 6) return json({ ok: false, message: "Mật khẩu tối thiểu 6 ký tự." });
        if (u === defUser(env).toLowerCase()) return json({ ok: false, message: "Tên này trùng admin mặc định." });
        if (await env.KEYS.get("admin:" + u)) return json({ ok: false, message: "Tài khoản đã tồn tại." });
        const salt = rnd(16);
        await env.KEYS.put("admin:" + u, JSON.stringify({ salt, hash: await sha256(salt + p), createdAt: Date.now(), createdBy: me.u }));
        return json({ ok: true });
      }
      if (action === "admin_users") {
        const names = await listAll(env, "admin:");
        return json({ ok: true, users: [defUser(env), ...names.map((n) => n.slice(6))] });
      }
      if (action === "admin_remove") {
        const u = String(b.user || "").trim().toLowerCase();
        if (u === defUser(env).toLowerCase()) return json({ ok: false, message: "Không xóa được admin mặc định." });
        await env.KEYS.delete("admin:" + u);
        return json({ ok: true });
      }

      return json({ ok: false, message: "Hành động không hợp lệ." }, 400);
    } catch (e) {
      return json({ ok: false, message: "Lỗi máy chủ: " + (e && e.message ? e.message : e) }, 500);
    }
  },
};
