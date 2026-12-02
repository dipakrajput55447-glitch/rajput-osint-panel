// Local smoke test: runs the Worker against a fake D1 built on node:sqlite.
// Usage: node tests/smoke.mjs
import { DatabaseSync } from "node:sqlite";
import worker from "../src/worker.mjs";

const sqlite = new DatabaseSync(":memory:");
function stmt(sql, params = []) {
  return {
    bind: (...p) => stmt(sql, p),
    async run() { const r = sqlite.prepare(sql).run(...params); return { meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } }; },
    async first() { return sqlite.prepare(sql).get(...params) ?? null; },
    async all() { return { results: sqlite.prepare(sql).all(...params) }; },
  };
}
const DB = { prepare: (s) => stmt(s), async batch(list) { const out = []; for (const s of list) out.push(await s.run()); return out; } };
const env = { DB, ASSETS: { fetch: async () => new Response("asset") }, SECRET_KEY: "test-secret-key-123", ADMIN_USERNAME: "boss", ADMIN_PASSWORD: "SuperSecret123!", MY_KEY: "abc" };

let cookie = "", csrf = "", pass = 0, fail = 0;
async function call(method, path, body, opts = {}) {
  const headers = { "content-type": "application/json", "CF-Connecting-IP": "1.2.3.4" };
  if (cookie && !opts.noCookie) headers.cookie = cookie;
  if (csrf && !opts.noCsrf) headers["X-CSRF-Token"] = csrf;
  const res = await worker.fetch(new Request("https://x.test" + path, { method, headers, body: body ? JSON.stringify(body) : undefined }), env);
  const sc = res.headers.get("set-cookie");
  if (sc) cookie = sc.split(";")[0];
  let data = {}; try { data = await res.json(); } catch {}
  return { status: res.status, data };
}
function check(name, cond, extra = "") { if (cond) { pass++; console.log("  ok  ", name); } else { fail++; console.log("  FAIL", name, extra); } }

let r = await call("GET", "/api/admin/stats");
check("stats requires login (401)", r.status === 401);
r = await call("POST", "/api/admin/login", { username: "boss", password: "wrong" });
check("wrong password rejected", r.status === 401);
r = await call("POST", "/api/admin/login", { username: "boss", password: "SuperSecret123!" });
check("login ok + cookie", r.status === 200 && cookie.startsWith("sid="));
r = await call("GET", "/api/admin/me"); csrf = r.data.csrf;
check("me returns csrf", r.status === 200 && r.data.admin === "boss" && csrf.length > 20);
r = await call("POST", "/api/admin/maintenance", { on: true }, { noCsrf: true });
check("write without CSRF blocked (403)", r.status === 403);

r = await call("POST", "/api/admin/users", { count: 2, regular_credits: 10, premium_credits: 5, label: "t" });
const created = r.data.created || [];
check("generate 2 users", r.status === 200 && created.length === 2 && /^RJP\d{7}$/.test(created[0].user_id) && created[0].password.length === 12, JSON.stringify(r.data));
r = await call("GET", "/api/admin/users");
check("list users hides password hash", r.data.users.length === 2 && !("password_hash" in r.data.users[0]));
const uid = r.data.users[0].id;
r = await call("POST", `/api/admin/users/${uid}/credits`, { type: "regular", action: "add", amount: 15 });
check("add credits", r.data.user.regular_credits === 25, JSON.stringify(r.data));
r = await call("POST", `/api/admin/users/${uid}/credits`, { type: "premium", action: "remove", amount: 99 });
check("remove credits floors at 0", r.data.user.premium_credits === 0);
r = await call("POST", `/api/admin/users/${uid}/credits`, { type: "regular", action: "set", amount: 7 });
check("set credits", r.data.user.regular_credits === 7);
r = await call("POST", `/api/admin/users/${uid}/credits`, { type: "regular", action: "add", amount: -5 });
check("negative amount rejected", r.status === 400);

r = await call("POST", "/api/admin/codes", { credit_type: "premium", amount: 20, count: 120 });
check("bulk 120 codes unique", r.status === 200 && new Set(r.data.codes).size === 120 && /^RJP-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(r.data.codes[0]));
const code = r.data.codes[0];
r = await call("POST", "/api/admin/codes", { credit_type: "regular", amount: 1, count: 501 });
check("count over 500 rejected", r.status === 400);

const u0 = created.find((x) => true);
const userRow = (await call("GET", "/api/admin/users")).data.users.find((x) => x.user_id === u0.user_id);
r = await call("POST", "/api/public/redeem", { user_id: u0.user_id, password: "bad", code }, { noCookie: true });
check("redeem wrong password 401", r.status === 401);
r = await call("POST", "/api/public/redeem", { user_id: u0.user_id, password: u0.password, code }, { noCookie: true });
check("redeem works", r.status === 200 && r.data.premium_credits === userRow.premium_credits + 20, JSON.stringify(r.data));
r = await call("POST", "/api/public/redeem", { user_id: u0.user_id, password: u0.password, code }, { noCookie: true });
check("code cannot be reused", r.status === 400);

r = await call("POST", `/api/admin/users/${userRow.id}/status`, { status: "suspended" });
check("suspend user", r.data.user.status === "suspended");
const code2 = (await call("POST", "/api/admin/codes", { credit_type: "regular", amount: 3, count: 1 })).data.codes[0];
r = await call("POST", "/api/public/redeem", { user_id: u0.user_id, password: u0.password, code: code2 }, { noCookie: true });
check("suspended user blocked (403)", r.status === 403);
r = await call("POST", `/api/admin/users/${userRow.id}/status`, { status: "active" });
check("activate user", r.data.user.status === "active");

r = await call("POST", "/api/admin/maintenance", { on: true, message: "Back soon" });
check("maintenance ON", r.data.maintenance === true);
r = await call("POST", "/api/public/redeem", { user_id: u0.user_id, password: u0.password, code: code2 }, { noCookie: true });
check("redeem blocked in maintenance (503)", r.status === 503);
r = await call("GET", "/api/public/status", null, { noCookie: true });
check("public status shows maintenance", r.data.maintenance === true && r.data.message === "Back soon");
await call("POST", "/api/admin/maintenance", { on: false, message: "" });

r = await call("POST", "/api/admin/apis", { name: "Bad", base_url: "http://insecure.com", method: "GET", auth_type: "none" });
check("http URL rejected", r.status === 400);
r = await call("POST", "/api/admin/apis", { name: "Bad2", base_url: "https://127.0.0.1/x", method: "GET", auth_type: "none" });
check("IP/localhost URL rejected", r.status === 400);
r = await call("POST", "/api/admin/apis", { name: "Bad3", base_url: "https://example.com", method: "GET", auth_type: "header", auth_name: "X-Key", key_env_var: "ADMIN_PASSWORD" });
check("reserved secret name rejected", r.status === 400);
r = await call("POST", "/api/admin/apis", { name: "Demo", base_url: "https://example.com/health", method: "GET", auth_type: "header", auth_name: "X-Key", key_env_var: "MY_KEY", timeout: 5 });
check("add API", r.status === 200 && r.data.api.key_configured === true && !JSON.stringify(r.data).includes("abc"));
const apiId = r.data.api.id;
r = await call("PUT", `/api/admin/apis/${apiId}`, { name: "Demo", base_url: "https://example.com/v2", method: "GET", auth_type: "none", timeout: 5 });
check("edit API", r.data.api.base_url.endsWith("/v2") && r.data.api.key_env_var === "");
r = await call("POST", `/api/admin/apis/${apiId}/toggle`);
check("disable API", r.data.api.enabled === false);
r = await call("POST", `/api/admin/apis/${apiId}/test`);
check("test API returns result (network may be offline)", r.status === 200 && typeof r.data.result.ok === "boolean", JSON.stringify(r.data));
console.log("       test result:", JSON.stringify(r.data.result));

r = await call("POST", "/api/admin/announcements", { title: "Hello", body: "World", level: "warning" });
check("add announcement", r.status === 200 && r.data.announcement.active === true);
const nid = r.data.announcement.id;
r = await call("POST", `/api/admin/announcements/${nid}/toggle`);
check("hide announcement", r.data.announcement.active === false);
r = await call("PUT", `/api/admin/announcements/${nid}`, { title: "Hello2", body: "x", level: "info" });
check("edit announcement", r.data.announcement.title === "Hello2");
await call("POST", `/api/admin/announcements/${nid}/toggle`);
r = await call("GET", "/api/public/status", null, { noCookie: true });
check("public status lists active announcement", r.data.announcements.length === 1);

r = await call("GET", "/api/admin/stats");
check("stats consistent", r.data.users_total === 2 && r.data.codes_total === 121 && r.data.codes_redeemed === 1 && r.data.apis_total === 1, JSON.stringify(r.data));
r = await call("GET", "/api/admin/logs?q=credits");
check("logs searchable", r.data.logs.length >= 3);

r = await call("DELETE", `/api/admin/users/${userRow.id}`);
check("remove user", r.status === 200);
r = await call("POST", "/api/admin/logout");
r = await call("GET", "/api/admin/me");
check("logged out session cleared", r.status === 401 || cookie === "sid=");

// lockout: 5 wrong attempts then block, even with the right password
cookie = ""; csrf = "";
for (let i = 0; i < 5; i++) await call("POST", "/api/admin/login", { username: "boss", password: "nope" });
r = await call("POST", "/api/admin/login", { username: "boss", password: "SuperSecret123!" });
check("lockout after 5 failures (429)", r.status === 429);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
