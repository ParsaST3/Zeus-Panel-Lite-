/**
 * ZEUS Lite Deployer — ویزارد ساخت خودکار پنل روی حساب Cloudflare
 * ---------------------------------------------------------------
 * کاربر توکن API را وارد می‌کند؛ این Worker:
 *   ۱) توکن را بررسی و اکانت‌ها را لیست می‌کند
 *   ۲) ساب‌دامین workers.dev را (در صورت نیاز) ثبت می‌کند
 *   ۳) دیتابیس D1 را می‌سازد
 *   ۴) سورس ZEUS Lite را به‌عنوان Worker آپلود می‌کند (با binding دیتابیس)
 *   ۵) آدرس workers.dev را فعال می‌کند و لینک پنل را برمی‌گرداند
 *
 * توکن نه ذخیره می‌شود و نه لاگ؛ فقط در همان درخواست استفاده می‌شود.
 */

import { LITE_SOURCE, LITE_VERSION } from "./lite-source.js";

const DEPLOYER_VERSION = "1.0.0";
const DEFAULT_API = "https://api.cloudflare.com/client/v4";
const ACCOUNT_RE = /^[0-9a-f]{32}$/i;
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,51}[a-z0-9]$/;

/* ------------------------------------------------------------------ */
/*  ابزارها                                                           */
/* ------------------------------------------------------------------ */
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extra,
    },
  });

const html = (body) =>
  new Response(body, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy":
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    },
  });

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const apiBase = (env) => (env && env.CF_API_BASE) || DEFAULT_API;

function randomId(size = 6) {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  return Array.from(crypto.getRandomValues(new Uint8Array(size)), (b) => alphabet[b % alphabet.length]).join("");
}

function friendly(message, code) {
  const text = String(message || "");
  if (/10000|Authentication|authenticated|Invalid API Token/i.test(text)) {
    return "توکن معتبر نیست یا منقضی شده است.";
  }
  if (/permission|not authorized|Unauthorized|10001|10002|10003|10004/i.test(text)) {
    return "توکن دسترسی کافی ندارد. دسترسی Workers Scripts:Edit و D1:Edit لازم است.";
  }
  if (/workers\.dev|subdomain/i.test(text) && /not|missing|enable|registr/i.test(text)) {
    return "ساب‌دامین workers.dev برای این اکانت فعال/ثبت نشده و توکن اجازه ثبت آن را ندارد.";
  }
  if (/already exists|duplicate/i.test(text)) {
    return "منبعی با این نام از قبل وجود دارد. نام پنل را تغییر دهید.";
  }
  return text || "خطای نامشخص (کد " + (code || "?") + ")";
}

/* ------------------------------------------------------------------ */
/*  کلادفلر API                                                       */
/* ------------------------------------------------------------------ */
async function cf(env, token, path, init = {}) {
  const headers = { Authorization: "Bearer " + token };
  const opts = { method: init.method || "GET", headers };
  if (init.body !== undefined) {
    opts.body = init.body;
    if (typeof init.body === "string") headers["Content-Type"] = "application/json";
  }
  const res = await fetch(apiBase(env) + path, opts);
  const text = await res.text();
  let data = {};
  try {
    data = JSON.parse(text);
  } catch (e) {
    data = {};
  }
  if (!res.ok || data.success === false) {
    const msg =
      (data.errors || [])
        .map((e) => e.message)
        .filter(Boolean)
        .join(" | ") ||
      text.slice(0, 200) ||
      "HTTP " + res.status;
    const err = new Error(msg);
    err.status = res.status;
    err.code = data.errors && data.errors[0] && data.errors[0].code;
    throw err;
  }
  return data.result;
}

async function verifyToken(env, token) {
  return cf(env, token, "/user/tokens/verify");
}

async function listAccounts(env, token) {
  const accounts = await cf(env, token, "/accounts?per_page=50");
  return (accounts || []).map((a) => ({ id: a.id, name: a.name }));
}

async function ensureSubdomain(env, token, account) {
  let info = null;
  try {
    info = await cf(env, token, `/accounts/${account}/workers/subdomain`);
  } catch (e) {
    info = null;
  }
  if (info && info.subdomain) return { subdomain: info.subdomain, created: false };

  const made = await cf(env, token, `/accounts/${account}/workers/subdomain`, {
    method: "PUT",
    body: JSON.stringify({ subdomain: "zeus-" + randomId(7) }),
  });
  return { subdomain: made.subdomain, created: true };
}

function databaseName(name) {
  return name.slice(0, 26) + "-db";
}

async function ensureDatabase(env, token, account, name) {
  const dbName = databaseName(name);
  try {
    const db = await cf(env, token, `/accounts/${account}/d1/database`, {
      method: "POST",
      body: JSON.stringify({ name: dbName }),
    });
    return { id: db.uuid, name: db.name || dbName, created: true };
  } catch (err) {
    // اگر قبلاً ساخته شده، همان را پیدا کن
    let list = [];
    try {
      list = await cf(env, token, `/accounts/${account}/d1/database?per_page=100`);
    } catch (e) {
      list = [];
    }
    const found = (list || []).find((d) => d.name === dbName);
    if (found) return { id: found.uuid, name: found.name, created: false };
    throw err;
  }
}

async function uploadWorker(env, token, account, name, dbId) {
  const metadata = {
    main_module: "index.js",
    compatibility_date: "2026-01-01",
    bindings: [{ type: "d1", name: "DB", id: dbId }],
  };
  const form = new FormData();
  form.append("metadata", new Blob([JSON.stringify(metadata)], { type: "application/json" }), "metadata.json");
  form.append("index.js", new Blob([LITE_SOURCE], { type: "application/javascript+module" }), "index.js");

  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await cf(env, token, `/accounts/${account}/workers/scripts/${name}`, { method: "PUT", body: form });
      return;
    } catch (err) {
      lastError = err;
      const retryable = /database|D1|not found|binding/i.test(err.message || "");
      if (!retryable || attempt === 2) throw err;
      await sleep(1500);
    }
  }
  throw lastError || new Error("upload failed");
}

async function enableWorkersDev(env, token, account, name) {
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await cf(env, token, `/accounts/${account}/workers/scripts/${name}/subdomain`, {
        method: "POST",
        body: JSON.stringify({ enabled: true, previews_enabled: false }),
      });
      return;
    } catch (err) {
      lastError = err;
      if (attempt === 2) throw err;
      await sleep(1000);
    }
  }
  throw lastError || new Error("subdomain enable failed");
}

/* ------------------------------------------------------------------ */
/*  API                                                               */
/* ------------------------------------------------------------------ */
async function handleApi(request, env, url) {
  const path = url.pathname;
  if (request.method !== "POST") return json({ error: "Method Not Allowed" }, 405);
  const body = await request.json().catch(() => ({}));
  const token = String(body.token || "")
    .replace(/^Bearer\s+/i, "")
    .trim();
  if (!token || token.length < 20 || token.length > 300) {
    return json({ error: "توکن API را وارد کنید." }, 400);
  }

  try {
    if (path === "/api/verify") {
      let verify = null;
      let verifyError = null;
      try {
        verify = await verifyToken(env, token);
      } catch (err) {
        verifyError = err;
      }
      let accounts = [];
      let accountsError = null;
      try {
        accounts = await listAccounts(env, token);
      } catch (err) {
        accountsError = friendly(err.message, err.code);
      }
      if (!verify && !accounts.length) {
        throw verifyError || new Error(accountsError || "توکن معتبر نیست.");
      }
      return json({
        status: (verify && verify.status) || "active",
        accounts,
        accountsError,
        liteVersion: LITE_VERSION,
        deployerVersion: DEPLOYER_VERSION,
      });
    }

    const account = String(body.account || "").trim();
    if (!ACCOUNT_RE.test(account)) {
      return json({ error: "شناسه اکانت معتبر نیست." }, 400);
    }

    if (path === "/api/subdomain") {
      const result = await ensureSubdomain(env, token, account);
      return json(result);
    }

    const name = String(body.name || "")
      .trim()
      .toLowerCase();
    if (!NAME_RE.test(name)) {
      return json({ error: "نام پنل باید با حرف/عدد شروع شود و فقط شامل a-z، 0-9 و - باشد (۲ تا ۵۳ کاراکتر)." }, 400);
    }

    if (path === "/api/database") {
      const db = await ensureDatabase(env, token, account, name);
      return json({ id: db.id, name: db.name, created: db.created, dbName: databaseName(name) });
    }

    if (path === "/api/deploy") {
      const dbId = String(body.db || "").trim();
      if (!/^[0-9a-f-]{8,64}$/i.test(dbId)) {
        return json({ error: "شناسه دیتابیس معتبر نیست." }, 400);
      }
      await uploadWorker(env, token, account, name, dbId);
      await enableWorkersDev(env, token, account, name);
      let subdomain = String(body.subdomain || "").trim();
      if (!subdomain) {
        const info = await cf(env, token, `/accounts/${account}/workers/subdomain`);
        subdomain = info && info.subdomain;
      }
      if (!subdomain) {
        return json({ error: "ساب‌دامین workers.dev پیدا نشد؛ آن را در داشبورد کلادفلر ثبت کنید." }, 400);
      }
      return json({
        url: `https://${name}.${subdomain}.workers.dev/panel`,
        root: `https://${name}.${subdomain}.workers.dev`,
        script: name,
        subdomain,
        database: databaseName(name),
        liteVersion: LITE_VERSION,
      });
    }
  } catch (err) {
    const status = err.status === 401 || err.status === 403 ? 403 : 400;
    return json({ error: friendly(err.message, err.code), detail: err.message, code: err.code || null }, status);
  }

  return json({ error: "Not Found" }, 404);
}

/* ------------------------------------------------------------------ */
/*  Worker                                                            */
/* ------------------------------------------------------------------ */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      return handleApi(request, env, url);
    }
    if (request.method !== "GET") return new Response("Method Not Allowed", { status: 405 });
    return html(WIZARD_HTML.replaceAll("{{V}}", DEPLOYER_VERSION).replaceAll("{{LITE}}", LITE_VERSION));
  },
};

/* ------------------------------------------------------------------ */
/*  رابط کاربری ویزارد                                                */
/* ------------------------------------------------------------------ */
const WIZARD_HTML = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZEUS Lite — نصب خودکار</title>
<style>
:root{--bg:#0a0e14;--card:#111823;--card2:#0d131c;--bd:#1f2a39;--tx:#e8eef7;--mut:#8b98ac;--acc:#f5b301;--ok:#2dd4a7;--bad:#f2555a}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{font-family:Vazirmatn,system-ui,-apple-system,Tahoma,sans-serif;background:radial-gradient(900px 500px at 85% -10%,#1a2433 0,var(--bg) 55%);color:var(--tx);min-height:100vh;font-size:14px}
.hidden{display:none!important}
.wrap{max-width:660px;margin:0 auto;padding:26px 16px 60px}
header{display:flex;align-items:center;justify-content:space-between;margin-bottom:22px}
.brand{font-size:21px;font-weight:800;display:flex;align-items:center;gap:8px}
.brand b{color:var(--acc)}
.brand small{font-size:10px;color:var(--mut);border:1px solid var(--bd);border-radius:999px;padding:3px 8px;font-weight:600}
.stepper{display:flex;gap:6px;list-style:none;padding:0;margin:0 0 18px}
.stepper li{flex:1;display:flex;align-items:center;gap:7px;font-size:11px;color:var(--mut);background:#0d131c;border:1px solid var(--bd);border-radius:10px;padding:9px 10px}
.stepper li b{width:19px;height:19px;border-radius:50%;border:1px solid var(--bd);display:inline-flex;align-items:center;justify-content:center;font-size:10px;background:#0a1018}
.stepper li.active{color:var(--tx);border-color:#3a4a60}
.stepper li.active b{border-color:var(--acc);color:var(--acc)}
.stepper li.done{color:var(--ok)}
.stepper li.done b{background:rgba(45,212,167,.12);border-color:#1d5a4a;color:var(--ok)}
.card{background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--bd);border-radius:16px;padding:20px;margin-bottom:16px;box-shadow:0 10px 30px rgba(0,0,0,.2)}
h1,h2{margin:0 0 8px;font-weight:800}
a{color:var(--acc)}
a:hover{color:#ffd35c}
h1{font-size:17px}
h2{font-size:16px}
p{margin:0 0 14px;color:var(--mut);font-size:12.5px;line-height:2}
label{display:flex;flex-direction:column;gap:6px;font-size:11px;color:var(--mut);margin-bottom:12px}
input,select,button{font-family:inherit;font-size:13px}
input,select{width:100%;background:#0a1018;border:1px solid var(--bd);color:var(--tx);border-radius:10px;padding:11px 12px;outline:none;transition:border-color .15s}
input:focus,select:focus{border-color:#3a4f6b}
input[dir=ltr]{direction:ltr;text-align:left;font-family:ui-monospace,Consolas,monospace;font-size:12px}
button{cursor:pointer;border-radius:10px;border:1px solid var(--bd);background:#16202e;color:var(--tx);padding:10px 16px;transition:.15s}
button:hover{border-color:#38506e;background:#1a2637}
button:disabled{opacity:.55;cursor:not-allowed}
button.primary{background:linear-gradient(180deg,#f7c02c,#e0a200);color:#1a1200;border-color:#f5b301;font-weight:800}
button.primary:hover{filter:brightness(1.06)}
button.ghost{background:transparent}
button.link{background:none;border:none;color:var(--acc);padding:0;font-size:12px;text-decoration:underline}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row.end{justify-content:flex-end}
.grow{flex:1}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 14px}
.chip{font-size:10px;color:#c8d4e4;background:#101a27;border:1px solid #263549;border-radius:999px;padding:4px 9px;direction:ltr}
.note{font-size:11px;color:var(--mut);line-height:1.9;background:#0c131d;border:1px dashed #243247;border-radius:10px;padding:10px 12px;margin:0 0 14px}
.err{color:#ffb4b6;font-size:12px;background:#241013;border:1px solid #4a2226;border-radius:9px;padding:9px 11px;margin-top:10px;line-height:1.8}
.err:empty{display:none}
.plist{list-style:none;padding:0;margin:0 0 6px}
.plist li{display:flex;gap:10px;align-items:center;padding:9px 2px;border-bottom:1px solid #172130;font-size:12.5px;color:#c3cedd}
.plist li:last-child{border-bottom:none}
.plist .ic{width:20px;height:20px;border-radius:50%;border:1px solid #2b3a4d;display:inline-flex;align-items:center;justify-content:center;font-size:11px;color:var(--mut);flex:none}
.plist li.run .ic{border-color:#5a4a1c;color:var(--acc);animation:pulse 1s infinite alternate}
.plist li.ok .ic{background:rgba(45,212,167,.12);border-color:#1d5a4a;color:var(--ok)}
.plist li.bad .ic{background:rgba(242,85,90,.12);border-color:#5a2a2e;color:var(--bad)}
@keyframes pulse{from{opacity:.45}to{opacity:1}}
.done-hero{text-align:center;padding:8px 0 4px}
.done-hero .check{width:58px;height:58px;border-radius:50%;background:rgba(45,212,167,.12);border:1px solid #1d5a4a;color:var(--ok);display:flex;align-items:center;justify-content:center;font-size:26px;margin:0 auto 12px}
.url-box{direction:ltr;text-align:left;font-family:ui-monospace,Consolas,monospace;font-size:12px;background:#0a1018;border:1px solid #2b3a4d;border-radius:10px;padding:11px 12px;word-break:break-all;color:#d7e6ff;margin:6px 0 12px}
.meta{font-size:11px;color:var(--mut);direction:ltr;text-align:left;margin-top:12px;line-height:1.9}
footer{text-align:center;color:#4a586c;font-size:10.5px;margin-top:22px;line-height:2}
@media(max-width:560px){.stepper li{font-size:10px;padding:7px 6px}.stepper li b{display:none}.wrap{padding:18px 10px 40px}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">⚡ ZEUS <b>Lite</b> <small>Deployer</small></div>
    <div class="row" style="gap:6px"><span class="chip" id="ver">v{{V}}</span></div>
  </header>

  <ol class="stepper">
    <li id="sp1" class="active"><b>۱</b>اتصال</li>
    <li id="sp2"><b>۲</b>تنظیمات</li>
    <li id="sp3"><b>۳</b>ساخت</li>
  </ol>

  <section class="card" id="card-token">
    <h1>اتصال به حساب Cloudflare</h1>
    <p>یک API Token بسازید و اینجا وارد کنید. توکن فقط برای همین درخواست استفاده می‌شود و <b>ذخیره نمی‌شود</b>.</p>
    <div class="chips">
      <span class="chip">Workers Scripts : Edit</span>
      <span class="chip">D1 : Edit</span>
      <span class="chip">Account Settings : Read</span>
    </div>
    <p style="margin-bottom:10px"><a class="link" href="https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_scripts%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22d1%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22account_settings%22%2C%22type%22%3A%22read%22%7D%5D&accountId=*&zoneId=all&name=ZEUS+Lite" target="_blank" rel="noopener">ساخت توکن با دسترسی‌های آماده ↗</a></p>
    <form id="token-form">
      <label>API Token
        <input id="token" dir="ltr" type="password" placeholder="v1.0-..." autocomplete="off" spellcheck="false">
      </label>
      <button class="primary" id="btn-verify" type="submit" style="width:100%">اتصال و بررسی توکن</button>
    </form>
    <div class="err" id="err-token"></div>
    <div class="note" style="margin-top:14px">توکن باید به اکانت موردنظر دسترسی داشته باشد (Account API Token یا User API Token با دسترسی اکانت). توکن فقط در حافظه‌ی همین صفحه استفاده می‌شود.</div>
  </section>

  <section class="card hidden" id="card-config">
    <h1>مشخصات پنل</h1>
    <p>اکانت مقصد و نام پنل را انتخاب کنید. نام، هم برای Worker و هم برای دیتابیس استفاده می‌شود.</p>
    <label>اکانت Cloudflare
      <select id="account"></select>
    </label>
    <label class="hidden" id="accid-wrap">Account ID
      <input id="accid" dir="ltr" placeholder="32 کاراکتر hex">
    </label>
    <label>نام پنل
      <div class="row" style="gap:6px">
        <input id="name" class="grow" dir="ltr" style="flex:1" placeholder="zeus-lite-a1b2" maxlength="53">
        <button type="button" class="ghost" id="btn-rand" title="نام تصادفی">🎲</button>
      </div>
    </label>
    <div class="note">اگر این نام قبلاً روی اکانت وجود داشته باشد، همان Worker به‌روزرسانی می‌شود. برای پنل جدید نام تازه بگذارید.</div>
    <div class="row end">
      <button type="button" class="ghost" id="btn-back">بازگشت</button>
      <button type="button" class="primary" id="btn-build">🚀 ساخت پنل</button>
    </div>
    <div class="err" id="err-config"></div>
  </section>

  <section class="card hidden" id="card-progress">
    <h1>در حال ساخت پنل…</h1>
    <ul class="plist">
      <li id="st-sub"><span class="ic">•</span><div>ثبت/بررسی ساب‌دامین workers.dev</div></li>
      <li id="st-db"><span class="ic">•</span><div>ساخت دیتابیس D1</div></li>
      <li id="st-up"><span class="ic">•</span><div>آپلود Worker و اتصال دیتابیس</div></li>
      <li id="st-en"><span class="ic">•</span><div>فعال‌سازی آدرس پنل</div></li>
    </ul>
    <div class="err" id="build-err"></div>
    <div class="row end" id="retry-row" style="margin-top:12px">
      <button type="button" class="ghost" id="btn-retryname">تغییر نام</button>
      <button type="button" class="primary" id="btn-retry">تلاش دوباره</button>
    </div>
  </section>

  <section class="card hidden" id="card-done">
    <div class="done-hero">
      <div class="check">✓</div>
      <h2>پنل شما آماده است</h2>
      <p style="margin-bottom:6px">آدرس زیر را باز کنید و در اولین ورود، رمز عبور را تعیین کنید.</p>
    </div>
    <div class="url-box" id="panel-url">—</div>
    <div class="row">
      <button type="button" class="primary grow" id="btn-open">باز کردن پنل ↗</button>
      <button type="button" class="ghost" id="btn-copy">کپی لینک</button>
    </div>
    <div class="meta" id="done-meta"></div>
    <div class="note" style="margin-top:14px">توکن شما ذخیره نشده است. برای ساخت پنل بعدی می‌توانید همین صفحه را دوباره باز کنید.</div>
  </section>

  <footer>
    ZEUS Lite Deployer • نسخه {{V}} • پنل {{LITE}}<br>
    ساخته‌شده روی Cloudflare Workers + D1
  </footer>
</div>

<script>
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var state = { token: '', accounts: [], name: '', current: '' };

  function randomName() {
    var chars = 'abcdefghijkmnpqrstuvwxyz23456789';
    var s = '';
    for (var i = 0; i < 4; i++) s += chars[Math.floor(Math.random() * chars.length)];
    return 'zeus-lite-' + s;
  }

  function toast(msg) {
    var el = $('build-err');
    if (el) el.textContent = msg;
  }

  async function api(path, body) {
    var res = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    var data = {};
    try { data = await res.json(); } catch (e) {}
    if (!res.ok) throw new Error(data.error || ('خطا ' + res.status));
    return data;
  }

  function setCard(name) {
    ['token', 'config', 'progress', 'done'].forEach(function (k) {
      var el = $('card-' + k);
      if (el) el.classList.toggle('hidden', k !== name);
    });
  }

  function step(n, cls) {
    var el = $('sp' + n);
    if (!el) return;
    el.classList.remove('active', 'done');
    if (cls) el.classList.add(cls);
  }

  function mark(key, cls, text) {
    var el = $('st-' + key);
    if (!el) return;
    el.classList.remove('run', 'ok', 'bad');
    if (cls) el.classList.add(cls);
    var ic = el.querySelector('.ic');
    if (ic) ic.textContent = cls === 'ok' ? '✓' : cls === 'bad' ? '✕' : '•';
    if (text) el.querySelector('div').textContent = text;
  }

  function resetProgress() {
    state.current = '';
    ['sub', 'db', 'up', 'en'].forEach(function (k) { mark(k, '', null); });
    $('build-err').textContent = '';
    $('retry-row').classList.add('hidden');
  }

  $('token-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    $('err-token').textContent = '';
    var token = $('token').value.trim();
    if (token.length < 20) { $('err-token').textContent = 'توکن را کامل وارد کنید.'; return; }
    var btn = $('btn-verify');
    btn.disabled = true;
    btn.textContent = 'در حال بررسی…';
    try {
      var r = await api('/api/verify', { token: token });
      state.token = token;
      state.accounts = r.accounts || [];
      $('ver').textContent = 'v' + r.deployerVersion;

      var sel = $('account');
      sel.textContent = '';
      state.accounts.forEach(function (a) {
        var o = document.createElement('option');
        o.value = a.id;
        o.textContent = a.name;
        o.title = a.id;
        sel.appendChild(o);
      });
      var hasAccounts = state.accounts.length > 0;
      $('accid-wrap').classList.toggle('hidden', hasAccounts);
      if (!hasAccounts) sel.parentElement.classList.add('hidden');
      else sel.parentElement.classList.remove('hidden');

      if (!state.name) $('name').value = randomName();
      step(1, 'done');
      step(2, 'active');
      setCard('config');
      if (r.accountsError) {
        $('err-config').textContent = 'لیست اکانت‌ها دریافت نشد؛ Account ID را دستی وارد کنید. (' + r.accountsError + ')';
      }
    } catch (err) {
      $('err-token').textContent = err.message;
    } finally {
      btn.disabled = false;
      btn.textContent = 'اتصال و بررسی توکن';
    }
  });

  $('btn-rand').addEventListener('click', function () { $('name').value = randomName(); });

  $('btn-back').addEventListener('click', function () {
    step(1, 'active');
    step(2, '');
    setCard('token');
  });

  $('btn-retryname').addEventListener('click', function () {
    step(3, '');
    step(2, 'active');
    setCard('config');
  });

  async function build() {
    var account = $('account').value || $('accid').value.trim();
    var name = $('name').value.trim().toLowerCase();
    $('err-config').textContent = '';
    if (!/^[0-9a-f]{32}$/i.test(account)) { setCard('config'); $('err-config').textContent = 'اکانت را انتخاب یا Account ID را وارد کنید.'; return; }
    if (!/^[a-z0-9][a-z0-9-]{0,51}[a-z0-9]$/.test(name)) { setCard('config'); $('err-config').textContent = 'نام پنل معتبر نیست (a-z، 0-9، - و شروع/پایان با حرف یا عدد).'; return; }
    state.name = name;
    state.account = account;

    resetProgress();
    step(2, 'done');
    step(3, 'active');
    setCard('progress');

    try {
      state.current = 'sub';
      mark('sub', 'run');
      var sub = await api('/api/subdomain', { token: state.token, account: account });
      mark('sub', 'ok');

      state.current = 'db';
      mark('db', 'run');
      var db = await api('/api/database', { token: state.token, account: account, name: name });
      mark('db', 'ok');

      state.current = 'up';
      mark('up', 'run');
      var out = await api('/api/deploy', {
        token: state.token, account: account, name: name, db: db.id, subdomain: sub.subdomain,
      });
      mark('up', 'ok');
      state.current = 'en';
      mark('en', 'ok');
      showDone(out);
    } catch (err) {
      if (state.current) mark(state.current, 'bad');
      $('build-err').textContent = err.message;
      $('retry-row').classList.remove('hidden');
    }
  }

  $('btn-build').addEventListener('click', build);

  $('btn-retry').addEventListener('click', function () {
    build();
  });

  function showDone(out) {
    $('panel-url').textContent = out.url;
    $('btn-open').onclick = function () { window.open(out.url, '_blank', 'noopener'); };
    $('done-meta').textContent = 'worker: ' + out.script + '  •  db: ' + out.database + '  •  ' + out.subdomain + '.workers.dev';
    step(3, 'done');
    setCard('done');
    $('btn-copy').onclick = function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(out.url).then(function () { $('btn-copy').textContent = 'کپی شد ✓'; });
      } else {
        var ta = document.createElement('textarea');
        ta.value = out.url;
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand('copy'); $('btn-copy').textContent = 'کپی شد ✓'; } catch (e) {}
        ta.remove();
      }
    };
  }

  $('name').value = randomName();
})();
</script>
</body>
</html>`;
