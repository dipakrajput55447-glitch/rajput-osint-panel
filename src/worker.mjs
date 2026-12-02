// RAJPUT OSINT - Super Admin Panel  |  Cloudflare Worker + D1
// Static files are served from /public. Everything under /api/* is handled here.

const enc = new TextEncoder();
const MAX_CREDITS = 1_000_000;
const ENV_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const RESERVED_ENV = new Set(["ADMIN_USERNAME", "ADMIN_PASSWORD", "SECRET_KEY", "DB", "ASSETS"]);
const CODE_ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const PASS_ALPHA = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%";
const SESSION_MS = 8 * 3600 * 1000;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT UNIQUE NOT NULL, label TEXT DEFAULT '',
    password_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
    regular_credits INTEGER NOT NULL DEFAULT 0, premium_credits INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL, last_login TEXT)`,
  `CREATE TABLE IF NOT EXISTS codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL, credit_type TEXT NOT NULL,
    amount INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'unused', redeemed_by TEXT,
    redeemed_at TEXT, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS apis (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, base_url TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET', auth_type TEXT NOT NULL DEFAULT 'none',
    auth_name TEXT DEFAULT '', key_env_var TEXT DEFAULT '', timeout INTEGER NOT NULL DEFAULT 10,
    notes TEXT DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, last_test_ok INTEGER,
    last_test_code INTEGER, last_test_ms INTEGER, last_test_at TEXT, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, body TEXT DEFAULT '',
    level TEXT NOT NULL DEFAULT 'info', active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, admin TEXT, action TEXT NOT NULL,
    details TEXT DEFAULT '', ip TEXT, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)`,
  `CREATE TABLE IF NOT EXISTS attempts (ip TEXT PRIMARY KEY, count INTEGER NOT NULL, first_ts INTEGER NOT NULL)`,
];
let schemaReady = false;
async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch(SCHEMA.map((s) => db.prepare(s)));
  schemaReady = true;
}

class HttpError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}
const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status, headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
const nowIso = () => new Date().toISOString();

// ---------------------------------------------------------------- crypto
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function pick(alphabet, n) {
  let out = "";
  const limit = 256 - (256 % alphabet.length);
  while (out.length < n) {
    const buf = crypto.getRandomValues(new Uint8Array(32));
    for (const x of buf) { if (x < limit && out.length < n) out += alphabet[x % alphabet.length]; }
  }
  return out;
}
// Generated passwords are long and random, so a salted keyed hash is sufficient and
// fits the Workers CPU limit (slow KDFs like PBKDF2 are for human-chosen passwords).
async function hashPassword(env, pw) {
  const salt = pick(CODE_ALPHA, 16);
  return `h1$${salt}$${await hmac(env.SECRET_KEY, salt + pw)}`;
}
async function checkPassword(env, stored, pw) {
  const [v, salt, h] = String(stored).split("$");
  if (v !== "h1" || !salt || !h) return false;
  return safeEq(h, await hmac(env.SECRET_KEY, salt + pw));
}

// -------------------------------------------------------------- sessions
function getCookie(req, name) {
  for (const part of (req.headers.get("cookie") || "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}
async function readSession(req, env) {
  const t = getCookie(req, "sid");
  if (!t) return null;
  const [p, sig] = t.split(".");
  if (!p || !sig || !safeEq(sig, await hmac(env.SECRET_KEY, p))) return null;
  try {
    const d = JSON.parse(new TextDecoder().decode(unb64u(p)));
    return d.exp > Date.now() ? d : null;
  } catch { return null; }
}
async function makeSessionCookie(env, admin) {
  const p = b64u(enc.encode(JSON.stringify({ a: admin, csrf: pick(PASS_ALPHA.replace(/[!@#$%]/g, ""), 32), exp: Date.now() + SESSION_MS })));
  const sig = await hmac(env.SECRET_KEY, p);
  return { cookie: `sid=${p}.${sig}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_MS / 1000}`, token: p };
}

// --------------------------------------------------------------- helpers
async function readJson(req) {
  try { return (await req.json()) || {}; } catch { return {}; }
}
function toInt(v, lo, hi, field) {
  const n = Number(v);
  if (!Number.isInteger(n)) throw new HttpError(`${field} must be a number`);
  if (n < lo || n > hi) throw new HttpError(`${field} must be between ${lo} and ${hi}`);
  return n;
}
async function log(env, admin, action, details, ip) {
  await env.DB.prepare("INSERT INTO logs (admin, action, details, ip, created_at) VALUES (?,?,?,?,?)")
    .bind(admin || "system", action, String(details || "").slice(0, 500), ip || "", nowIso()).run();
}
async function getSetting(env, key, def = "") {
  const r = await env.DB.prepare("SELECT value FROM settings WHERE key=?").bind(key).first();
  return r ? r.value : def;
}
async function setSetting(env, key, value) {
  await env.DB.prepare("INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    .bind(key, value).run();
}
const apiOut = (env, a) => ({
  id: a.id, name: a.name, base_url: a.base_url, method: a.method, auth_type: a.auth_type,
  auth_name: a.auth_name, key_env_var: a.key_env_var,
  key_configured: !!(a.key_env_var && typeof env[a.key_env_var] === "string" && env[a.key_env_var]),
  timeout: a.timeout, notes: a.notes, enabled: !!a.enabled,
  last_test_ok: a.last_test_ok == null ? null : !!a.last_test_ok,
  last_test_code: a.last_test_code, last_test_ms: a.last_test_ms, last_test_at: a.last_test_at,
});
const newsOut = (n) => ({ ...n, active: !!n.active });

function cleanApi(d) {
  const name = String(d.name || "").trim().slice(0, 80);
  const url = String(d.base_url || "").trim().slice(0, 500);
  const method = String(d.method || "GET").toUpperCase();
  const auth = d.auth_type || "none";
  const authName = String(d.auth_name || "").trim().slice(0, 64);
  let envVar = String(d.key_env_var || "").trim();
  const notes = String(d.notes || "").trim().slice(0, 300);
  if (!name) throw new HttpError("Name is required");
  checkUrl(url);
  if (!["GET", "POST"].includes(method)) throw new HttpError("Method must be GET or POST");
  if (!["none", "header", "query", "bearer"].includes(auth)) throw new HttpError("Invalid auth type");
  if (auth !== "none") {
    if (!ENV_RE.test(envVar)) throw new HttpError("Key variable name must look like MY_API_KEY (A-Z, 0-9, _)");
    if (RESERVED_ENV.has(envVar)) throw new HttpError("That variable name is reserved");
  } else envVar = "";
  return { name, base_url: url, method, auth_type: auth, auth_name: authName, key_env_var: envVar,
    timeout: toInt(d.timeout ?? 10, 1, 30, "Timeout"), notes };
}
function checkUrl(url) {
  let u;
  try { u = new URL(url); } catch { throw new HttpError("Invalid URL"); }
  const h = u.hostname.toLowerCase();
  if (u.protocol !== "https:") throw new HttpError("URL must start with https://");
  if (u.username || u.password) throw new HttpError("URL must not contain credentials");
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || !h.includes(".")
      || /^[\d.]+$/.test(h) || h.includes(":") || h.startsWith("[")) {
    throw new HttpError("Use a public domain name (no IP addresses or internal hosts)");
  }
}

async function runApiTest(env, a) {
  try { checkUrl(a.base_url); } catch (e) { return { ok: false, error: e.message }; }
  const headers = { "User-Agent": "RajputOSINT-AdminPanel/1.0" };
  const target = new URL(a.base_url);
  if (a.auth_type !== "none") {
    const key = env[a.key_env_var];
    if (typeof key !== "string" || !key) return { ok: false, error: `Secret ${a.key_env_var} is not set in Cloudflare` };
    if (a.auth_type === "bearer") headers.Authorization = "Bearer " + key;
    else if (a.auth_type === "header") headers[a.auth_name || "X-API-Key"] = key;
    else target.searchParams.set(a.auth_name || "api_key", key);
  }
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), a.timeout * 1000);
  const start = Date.now();
  try {
    const res = await fetch(target.toString(), { method: a.method, headers, redirect: "manual", signal: ctl.signal });
    let size = 0;
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > 262144) { await reader.cancel(); break; }
      }
    }
    const code = res.status;
    // 3xx with redirect:manual shows as status 3xx (or 0 for opaque); treat <400 as reachable.
    return { ok: code < 400, status_code: code, ms: Date.now() - start, bytes: size,
      content_type: (res.headers.get("content-type") || "").slice(0, 60) };
  } catch (e) {
    return { ok: false, error: e.name === "AbortError" ? "Timeout" : "RequestFailed" };
  } finally { clearTimeout(timer); }
}

// ---------------------------------------------------------------- router
const routes = [];
const route = (method, path, fn, isAdmin = false) =>
  routes.push([method, new RegExp("^" + path.replace(/:(\w+)/g, "(?<$1>[^/]+)") + "$"), fn, isAdmin]);
// A() registers a route that needs a valid admin session (and a CSRF token on writes).
const A = (method, path, fn) => route(method, path, fn, true);

route("GET", "/api/health", async (c) => { await c.env.DB.prepare("SELECT 1").first(); return json({ status: "ok" }); });

// ----- public (client app) -----
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "content-type",
  "access-control-allow-methods": "GET,POST,OPTIONS" };
route("GET", "/api/public/status", async (c) => {
  const { results } = await c.env.DB.prepare(
    "SELECT title, body, level, created_at FROM announcements WHERE active=1 ORDER BY id DESC LIMIT 20").all();
  return json({ maintenance: (await getSetting(c.env, "maintenance_mode", "off")) === "on",
    message: await getSetting(c.env, "maintenance_message", ""), announcements: results }, 200, CORS);
});
route("POST", "/api/public/redeem", async (c) => {
  if ((await getSetting(c.env, "maintenance_mode", "off")) === "on") return json({ error: "Service is under maintenance" }, 503, CORS);
  const d = await readJson(c.req);
  const uid = String(d.user_id || "").trim();
  const code = String(d.code || "").trim().toUpperCase();
  const u = await c.env.DB.prepare("SELECT * FROM users WHERE user_id=?").bind(uid).first();
  if (!u || !(await checkPassword(c.env, u.password_hash, String(d.password || "")))) return json({ error: "Invalid credentials" }, 401, CORS);
  if (u.status !== "active") return json({ error: "Account is not active" }, 403, CORS);
  const row = await c.env.DB.prepare("SELECT * FROM codes WHERE code=?").bind(code).first();
  if (!row || row.status !== "unused") return json({ error: "Invalid or already used code" }, 400, CORS);
  const claim = await c.env.DB.prepare(
    "UPDATE codes SET status='redeemed', redeemed_by=?, redeemed_at=? WHERE id=? AND status='unused'")
    .bind(u.user_id, nowIso(), row.id).run();
  if (!claim.meta.changes) return json({ error: "Invalid or already used code" }, 400, CORS);
  const col = row.credit_type === "premium" ? "premium_credits" : "regular_credits";
  await c.env.DB.prepare(`UPDATE users SET ${col} = MIN(${col} + ?, ${MAX_CREDITS}), last_login=? WHERE id=?`)
    .bind(row.amount, nowIso(), u.id).run();
  await log(c.env, "user:" + u.user_id, "code_redeemed", `${row.code} +${row.amount} ${row.credit_type}`, c.ip);
  const f = await c.env.DB.prepare("SELECT regular_credits, premium_credits FROM users WHERE id=?").bind(u.id).first();
  return json({ ok: true, ...f }, 200, CORS);
});

// ----- admin session -----
route("POST", "/api/admin/login", async (c) => {
  const now = Date.now();
  let rec = await c.env.DB.prepare("SELECT count, first_ts FROM attempts WHERE ip=?").bind(c.ip).first();
  if (rec && now - rec.first_ts > 900000) {
    await c.env.DB.prepare("DELETE FROM attempts WHERE ip=?").bind(c.ip).run();
    rec = null;
  }
  if (rec && rec.count >= 5) throw new HttpError("Too many attempts. Try again in 15 minutes.", 429);
  const d = await readJson(c.req);
  const k = c.env.SECRET_KEY;
  const okU = safeEq(await hmac(k, "u:" + String(d.username || "")), await hmac(k, "u:" + c.env.ADMIN_USERNAME));
  const okP = safeEq(await hmac(k, "p:" + String(d.password || "")), await hmac(k, "p:" + c.env.ADMIN_PASSWORD));
  if (!(okU && okP)) {
    await c.env.DB.prepare(
      "INSERT INTO attempts (ip,count,first_ts) VALUES (?,1,?) ON CONFLICT(ip) DO UPDATE SET count=count+1")
      .bind(c.ip, now).run();
    await log(c.env, String(d.username || "?").slice(0, 64), "login_failed", "Invalid credentials", c.ip);
    throw new HttpError("Invalid username or password.", 401);
  }
  await c.env.DB.prepare("DELETE FROM attempts WHERE ip=?").bind(c.ip).run();
  const { cookie } = await makeSessionCookie(c.env, c.env.ADMIN_USERNAME);
  await log(c.env, c.env.ADMIN_USERNAME, "login", "Admin logged in", c.ip);
  return json({ ok: true }, 200, { "set-cookie": cookie });
});

// ----- everything below needs a valid session -----
A("GET", "/api/admin/me", async (c) => json({ admin: c.sess.a, csrf: c.sess.csrf }));
A("POST", "/api/admin/logout", async (c) => {
  await log(c.env, c.sess.a, "logout", "Admin logged out", c.ip);
  return json({ ok: true }, 200, { "set-cookie": "sid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0" });
});

A("GET", "/api/admin/stats", async (c) => {
  const since = new Date(Date.now() - 86400000).toISOString();
  const s = await c.env.DB.prepare(`SELECT
    (SELECT COUNT(*) FROM users) users_total,
    (SELECT COUNT(*) FROM users WHERE status='active') users_active,
    (SELECT COUNT(*) FROM users WHERE status='suspended') users_suspended,
    (SELECT COALESCE(SUM(regular_credits),0) FROM users) regular_credits,
    (SELECT COALESCE(SUM(premium_credits),0) FROM users) premium_credits,
    (SELECT COUNT(*) FROM codes) codes_total,
    (SELECT COUNT(*) FROM codes WHERE status='unused') codes_unused,
    (SELECT COUNT(*) FROM codes WHERE status='redeemed') codes_redeemed,
    (SELECT COUNT(*) FROM apis) apis_total,
    (SELECT COUNT(*) FROM apis WHERE enabled=1) apis_enabled,
    (SELECT COUNT(*) FROM announcements WHERE active=1) news_active,
    (SELECT COUNT(*) FROM logs WHERE created_at >= ?) actions_24h`).bind(since).first();
  return json({ ...s, maintenance: (await getSetting(c.env, "maintenance_mode", "off")) === "on",
    maintenance_message: await getSetting(c.env, "maintenance_message", "") });
});
A("POST", "/api/admin/maintenance", async (c) => {
  const d = await readJson(c.req);
  const on = !!d.on, msg = String(d.message || "").slice(0, 200);
  await setSetting(c.env, "maintenance_mode", on ? "on" : "off");
  await setSetting(c.env, "maintenance_message", msg);
  await log(c.env, c.sess.a, "maintenance", on ? "ON" : "OFF", c.ip);
  return json({ maintenance: on, maintenance_message: msg });
});

// users
const USER_COLS = "id, user_id, label, status, regular_credits, premium_credits, created_at, last_login";
A("GET", "/api/admin/users", async (c) => {
  const q = "%" + (c.url.searchParams.get("q") || "").trim() + "%";
  const { results } = await c.env.DB.prepare(
    `SELECT ${USER_COLS} FROM users WHERE user_id LIKE ?1 OR label LIKE ?1 ORDER BY id DESC LIMIT 200`).bind(q).all();
  return json({ users: results });
});
A("POST", "/api/admin/users", async (c) => {
  const d = await readJson(c.req);
  const count = toInt(d.count ?? 1, 1, 50, "Count");
  const reg = toInt(d.regular_credits ?? 0, 0, MAX_CREDITS, "Regular credits");
  const prem = toInt(d.premium_credits ?? 0, 0, MAX_CREDITS, "Premium credits");
  const label = String(d.label || "").trim().slice(0, 64);
  const created = [];
  for (let i = 0; i < count; i++) {
    const password = pick(PASS_ALPHA, 12);
    const hash = await hashPassword(c.env, password);
    for (let attempt = 0; attempt < 5; attempt++) {
      const user_id = "RJP" + pick("0123456789", 7);
      try {
        await c.env.DB.prepare(
          "INSERT INTO users (user_id,label,password_hash,regular_credits,premium_credits,created_at) VALUES (?,?,?,?,?,?)")
          .bind(user_id, label, hash, reg, prem, nowIso()).run();
        created.push({ user_id, password });
        break;
      } catch (e) { if (attempt === 4) throw e; }
    }
  }
  await log(c.env, c.sess.a, "user_create", `${count} user(s) R=${reg} P=${prem}`, c.ip);
  return json({ created });
});
async function userById(c, id) {
  const u = await c.env.DB.prepare(`SELECT ${USER_COLS} FROM users WHERE id=?`).bind(id).first();
  if (!u) throw new HttpError("User not found", 404);
  return u;
}
A("POST", "/api/admin/users/:id/status", async (c, p) => {
  const u = await userById(c, p.id);
  const status = (await readJson(c.req)).status;
  if (!["active", "suspended"].includes(status)) throw new HttpError("Invalid status");
  await c.env.DB.prepare("UPDATE users SET status=? WHERE id=?").bind(status, u.id).run();
  await log(c.env, c.sess.a, "user_" + status, u.user_id, c.ip);
  return json({ user: await userById(c, p.id) });
});
A("POST", "/api/admin/users/:id/credits", async (c, p) => {
  const u = await userById(c, p.id);
  const d = await readJson(c.req);
  if (!["regular", "premium"].includes(d.type) || !["add", "remove", "set"].includes(d.action)) throw new HttpError("Invalid type or action");
  const amt = toInt(d.amount, 0, MAX_CREDITS, "Amount");
  const col = d.type === "premium" ? "premium_credits" : "regular_credits";
  const expr = d.action === "add" ? `MIN(${col} + ?1, ${MAX_CREDITS})` : d.action === "remove" ? `MAX(${col} - ?1, 0)` : "?1";
  await c.env.DB.prepare(`UPDATE users SET ${col} = ${expr} WHERE id=?2`).bind(amt, u.id).run();
  await log(c.env, c.sess.a, "credits_" + d.action, `${u.user_id} ${d.type} ${amt}`, c.ip);
  return json({ user: await userById(c, p.id) });
});
A("POST", "/api/admin/users/:id/reset-password", async (c, p) => {
  const u = await userById(c, p.id);
  const password = pick(PASS_ALPHA, 12);
  await c.env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(await hashPassword(c.env, password), u.id).run();
  await log(c.env, c.sess.a, "user_reset_password", u.user_id, c.ip);
  return json({ user_id: u.user_id, password });
});
A("DELETE", "/api/admin/users/:id", async (c, p) => {
  const u = await userById(c, p.id);
  await c.env.DB.prepare("DELETE FROM users WHERE id=?").bind(u.id).run();
  await log(c.env, c.sess.a, "user_remove", u.user_id, c.ip);
  return json({ ok: true });
});

// codes
A("GET", "/api/admin/codes", async (c) => {
  const st = c.url.searchParams.get("status") || "";
  const ok = ["unused", "redeemed", "revoked"].includes(st);
  const stmt = ok
    ? c.env.DB.prepare("SELECT * FROM codes WHERE status=? ORDER BY id DESC LIMIT 300").bind(st)
    : c.env.DB.prepare("SELECT * FROM codes ORDER BY id DESC LIMIT 300");
  return json({ codes: (await stmt.all()).results });
});
A("POST", "/api/admin/codes", async (c) => {
  const d = await readJson(c.req);
  if (!["regular", "premium"].includes(d.credit_type)) throw new HttpError("Credit type must be regular or premium");
  const amount = toInt(d.amount, 1, MAX_CREDITS, "Amount");
  const count = toInt(d.count ?? 1, 1, 500, "Count");
  const codes = [];
  while (codes.length < count) {
    const code = "RJP-" + [pick(CODE_ALPHA, 4), pick(CODE_ALPHA, 4), pick(CODE_ALPHA, 4)].join("-");
    if (!codes.includes(code)) codes.push(code);
  }
  const ts = nowIso();
  for (let i = 0; i < codes.length; i += 50) {
    await c.env.DB.batch(codes.slice(i, i + 50).map((code) =>
      c.env.DB.prepare("INSERT INTO codes (code,credit_type,amount,created_at) VALUES (?,?,?,?)")
        .bind(code, d.credit_type, amount, ts)));
  }
  await log(c.env, c.sess.a, "codes_create", `${count} x ${amount} ${d.credit_type}`, c.ip);
  return json({ codes });
});
A("POST", "/api/admin/codes/:id/revoke", async (c, p) => {
  const r = await c.env.DB.prepare("UPDATE codes SET status='revoked' WHERE id=? AND status='unused'").bind(p.id).run();
  if (!r.meta.changes) throw new HttpError("Only unused codes can be revoked");
  await log(c.env, c.sess.a, "code_revoke", "id " + p.id, c.ip);
  return json({ ok: true });
});

// APIs
async function apiById(c, id) {
  const a = await c.env.DB.prepare("SELECT * FROM apis WHERE id=?").bind(id).first();
  if (!a) throw new HttpError("API not found", 404);
  return a;
}
async function dupName(c, name, exceptId) {
  const d = await c.env.DB.prepare("SELECT id FROM apis WHERE name=?").bind(name).first();
  if (d && d.id !== exceptId) throw new HttpError("An API with this name already exists");
}
A("GET", "/api/admin/apis", async (c) => {
  const { results } = await c.env.DB.prepare("SELECT * FROM apis ORDER BY id DESC").all();
  return json({ apis: results.map((a) => apiOut(c.env, a)) });
});
A("POST", "/api/admin/apis", async (c) => {
  const v = cleanApi(await readJson(c.req));
  await dupName(c, v.name, null);
  const r = await c.env.DB.prepare(
    "INSERT INTO apis (name,base_url,method,auth_type,auth_name,key_env_var,timeout,notes,created_at) VALUES (?,?,?,?,?,?,?,?,?)")
    .bind(v.name, v.base_url, v.method, v.auth_type, v.auth_name, v.key_env_var, v.timeout, v.notes, nowIso()).run();
  await log(c.env, c.sess.a, "api_add", v.name, c.ip);
  return json({ api: apiOut(c.env, await apiById(c, r.meta.last_row_id)) });
});
A("PUT", "/api/admin/apis/:id", async (c, p) => {
  const a = await apiById(c, p.id);
  const v = cleanApi(await readJson(c.req));
  await dupName(c, v.name, a.id);
  await c.env.DB.prepare(
    "UPDATE apis SET name=?,base_url=?,method=?,auth_type=?,auth_name=?,key_env_var=?,timeout=?,notes=? WHERE id=?")
    .bind(v.name, v.base_url, v.method, v.auth_type, v.auth_name, v.key_env_var, v.timeout, v.notes, a.id).run();
  await log(c.env, c.sess.a, "api_edit", v.name, c.ip);
  return json({ api: apiOut(c.env, await apiById(c, a.id)) });
});
A("POST", "/api/admin/apis/:id/toggle", async (c, p) => {
  const a = await apiById(c, p.id);
  await c.env.DB.prepare("UPDATE apis SET enabled=? WHERE id=?").bind(a.enabled ? 0 : 1, a.id).run();
  await log(c.env, c.sess.a, a.enabled ? "api_disable" : "api_enable", a.name, c.ip);
  return json({ api: apiOut(c.env, await apiById(c, a.id)) });
});
A("DELETE", "/api/admin/apis/:id", async (c, p) => {
  const a = await apiById(c, p.id);
  await c.env.DB.prepare("DELETE FROM apis WHERE id=?").bind(a.id).run();
  await log(c.env, c.sess.a, "api_delete", a.name, c.ip);
  return json({ ok: true });
});
A("POST", "/api/admin/apis/:id/test", async (c, p) => {
  const a = await apiById(c, p.id);
  const result = await runApiTest(c.env, a);
  await c.env.DB.prepare("UPDATE apis SET last_test_ok=?, last_test_code=?, last_test_ms=?, last_test_at=? WHERE id=?")
    .bind(result.ok ? 1 : 0, result.status_code ?? null, result.ms ?? null, nowIso(), a.id).run();
  await log(c.env, c.sess.a, "api_test", `${a.name} ok=${result.ok}`, c.ip);
  return json({ result, api: apiOut(c.env, await apiById(c, a.id)) });
});

// announcements
function cleanNews(d) {
  const title = String(d.title || "").trim().slice(0, 120);
  const body = String(d.body || "").trim().slice(0, 2000);
  if (!title) throw new HttpError("Title is required");
  if (!["info", "warning", "critical"].includes(d.level)) throw new HttpError("Invalid level");
  return { title, body, level: d.level };
}
async function newsById(c, id) {
  const n = await c.env.DB.prepare("SELECT * FROM announcements WHERE id=?").bind(id).first();
  if (!n) throw new HttpError("Not found", 404);
  return n;
}
A("GET", "/api/admin/announcements", async (c) => {
  const { results } = await c.env.DB.prepare("SELECT * FROM announcements ORDER BY id DESC LIMIT 200").all();
  return json({ announcements: results.map(newsOut) });
});
A("POST", "/api/admin/announcements", async (c) => {
  const v = cleanNews(await readJson(c.req));
  const r = await c.env.DB.prepare("INSERT INTO announcements (title,body,level,created_at) VALUES (?,?,?,?)")
    .bind(v.title, v.body, v.level, nowIso()).run();
  await log(c.env, c.sess.a, "news_add", v.title, c.ip);
  return json({ announcement: newsOut(await newsById(c, r.meta.last_row_id)) });
});
A("PUT", "/api/admin/announcements/:id", async (c, p) => {
  const n = await newsById(c, p.id);
  const v = cleanNews(await readJson(c.req));
  await c.env.DB.prepare("UPDATE announcements SET title=?, body=?, level=? WHERE id=?").bind(v.title, v.body, v.level, n.id).run();
  await log(c.env, c.sess.a, "news_edit", v.title, c.ip);
  return json({ announcement: newsOut(await newsById(c, n.id)) });
});
A("POST", "/api/admin/announcements/:id/toggle", async (c, p) => {
  const n = await newsById(c, p.id);
  await c.env.DB.prepare("UPDATE announcements SET active=? WHERE id=?").bind(n.active ? 0 : 1, n.id).run();
  await log(c.env, c.sess.a, n.active ? "news_hide" : "news_show", n.title, c.ip);
  return json({ announcement: newsOut(await newsById(c, n.id)) });
});
A("DELETE", "/api/admin/announcements/:id", async (c, p) => {
  const n = await newsById(c, p.id);
  await c.env.DB.prepare("DELETE FROM announcements WHERE id=?").bind(n.id).run();
  await log(c.env, c.sess.a, "news_delete", n.title, c.ip);
  return json({ ok: true });
});

// logs
A("GET", "/api/admin/logs", async (c) => {
  const q = "%" + (c.url.searchParams.get("q") || "").trim() + "%";
  const off = Math.max(0, parseInt(c.url.searchParams.get("offset") || "0", 10) || 0);
  const { results } = await c.env.DB.prepare(
    "SELECT * FROM logs WHERE action LIKE ?1 OR details LIKE ?1 OR admin LIKE ?1 ORDER BY id DESC LIMIT 50 OFFSET ?2")
    .bind(q, off).all();
  return json({ logs: results, next_offset: off + results.length, has_more: results.length === 50 });
});

// -------------------------------------------------------------- dispatch
async function handle(request, env, url) {
  if (!env.SECRET_KEY || !env.ADMIN_USERNAME || !env.ADMIN_PASSWORD) {
    throw new HttpError("Server not configured: set SECRET_KEY, ADMIN_USERNAME, ADMIN_PASSWORD secrets", 500);
  }
  if (String(env.ADMIN_PASSWORD).length < 10) throw new HttpError("ADMIN_PASSWORD must be at least 10 characters", 500);
  if (request.method === "OPTIONS" && url.pathname.startsWith("/api/public/")) {
    return new Response(null, { status: 204, headers: CORS });
  }
  await ensureSchema(env.DB);
  const c = { env, req: request, url, ip: request.headers.get("CF-Connecting-IP") || "", sess: null };
  for (const [method, re, fn, isAdmin] of routes) {
    if (method !== request.method) continue;
    const m = re.exec(url.pathname);
    if (!m) continue;
    if (isAdmin) {
      c.sess = await readSession(request, env);
      if (!c.sess) throw new HttpError("Unauthorized", 401);
      if (method !== "GET") {
        const tok = request.headers.get("X-CSRF-Token") || "";
        if (!safeEq(tok, c.sess.csrf)) throw new HttpError("Bad CSRF token", 403);
      }
    }
    return fn(c, m.groups || {});
  }
  throw new HttpError("Not found", 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
    try {
      return await handle(request, env, url);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.error("Unhandled error:", e && e.message);
      return json({ error: "Server error" }, 500);
    }
  },
};
