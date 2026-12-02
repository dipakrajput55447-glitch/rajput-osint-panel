# RAJPUT OSINT – SUPER ADMIN PANEL (Cloudflare + GitHub)

Cloudflare Worker (backend + API) + D1 database + black/red mobile-first frontend.
Render ya PostgreSQL ki zaroorat nahi.

Scope: sirf admin tools (users, credits, codes, API config, announcements, logs).
Koi personal/leaked record fetch ya store nahi hota. API "Test" sirf HTTP status,
speed aur size dikhata hai, response body nahi.

## Files
```
wrangler.jsonc        Cloudflare config (yahan D1 database ID paste karni hai)
package.json
src/worker.mjs        Poora backend + API
public/index.html     Login page
public/dashboard.html Admin dashboard
public/css/style.css  Black-red theme
public/js/app.js      Dashboard logic
public/js/login.js    Login logic
public/_headers       Security headers
tests/smoke.mjs       Local test (38 checks)
.dev.vars.example     Local secrets template
```

## Step 1 – Termux mein files nikalo
```bash
pkg update -y && pkg install -y git unzip nano nodejs
termux-setup-storage
cp ~/storage/downloads/rajput-cf-panel.zip ~/ && unzip rajput-cf-panel.zip && cd rajput-cf-panel
node tests/smoke.mjs        # "38 passed" aana chahiye
```

## Step 2 – Cloudflare D1 database (dash.cloudflare.com)
1. Login → **Storage & Databases → D1 SQL Database → Create**.
2. Name: `rajput-osint-db` → Create.
3. **Database ID** copy karo.
4. Termux mein: `nano wrangler.jsonc` → `PASTE-YOUR-D1-DATABASE-ID-HERE` ki jagah ID paste karo. Save: Ctrl+X, Y, Enter.

Tables apne aap ban jaati hain (pehli request par). Alag se SQL chalane ki zaroorat nahi.

## Step 3 – GitHub par upload
1. github.com par naya **private** repo banao: `rajput-osint-panel`.
2. Settings → Developer settings → Fine-grained token (Contents: read/write, sirf is repo ke liye).
```bash
git init && git branch -M main
git config user.name "YourName" && git config user.email "you@example.com"
git add . && git commit -m "Initial commit"
git remote add origin https://github.com/YOUR_USER/rajput-osint-panel.git
git push -u origin main     # password ki jagah token
```

## Step 4 – Cloudflare par deploy
1. dash.cloudflare.com → **Workers & Pages → Create → Import a repository** (GitHub connect karo).
2. Repo `rajput-osint-panel` chuno. Build command khali, deploy command `npx wrangler deploy`. Deploy.
3. Worker → **Settings → Variables and Secrets → Add** (type: **Secret**):
   - `ADMIN_USERNAME` = tumhara admin naam
   - `ADMIN_PASSWORD` = kam se kam 10 characters
   - `SECRET_KEY` = lamba random text (40+ characters)
4. Worker ka URL kholo (`https://rajput-osint-admin.<tumhara-subdomain>.workers.dev`) aur login karo.

Dashboard ke menu naam thode alag ho sakte hain; Cloudflare UI badalta rehta hai.

## Step 5 – API (tumhare client app / APK ke liye)
Base URL = tumhara worker URL.
- `GET  /api/health` → `{"status":"ok"}`
- `GET  /api/public/status` → maintenance + active announcements
- `POST /api/public/redeem` body `{"user_id","password","code"}` → credits add (maintenance mein 503)

Admin endpoints (`/api/admin/*`) login cookie + CSRF token maangte hain, sirf dashboard ke liye hain.

## Third-party API keys
1. Worker → Settings → Variables and Secrets → naya Secret, jaise `MY_PROVIDER_KEY`.
2. Panel → APIs → Add API → Auth type chuno aur sirf variable ka **naam** `MY_PROVIDER_KEY` likho.
3. **Test** dabao. Key database ya screen mein kabhi nahi aati.

## Security notes
- Admin password aur SECRET_KEY sirf Cloudflare Secrets mein rakho, GitHub par kabhi nahi.
- Login: 5 galat try ke baad 15 minute block. Session 8 ghante, HttpOnly + SameSite=Strict cookie.
- User passwords random hote hain (12 chars), salted keyed hash se store hote hain.
- Local test: `.dev.vars.example` ko `.dev.vars` copy karke `npx wrangler dev`.
