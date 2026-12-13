// deployer/src/lite-source.js
var LITE_VERSION = "1.0.0";
var LITE_SOURCE = `/**
 * ZEUS Lite — نسخه سبک پنل ZEUS برای Cloudflare Workers + D1
 * ---------------------------------------------------------
 * تنها یک فایل، بدون وابستگی خارجی، بدون CDN، بدون Tailwind.
 * هسته: VLESS over WebSocket + پنل مدیریت کاربران + لینک اشتراک.
 *
 * Deploy:  npx wrangler deploy
 */

import { connect } from "cloudflare:sockets";

const VERSION = "1.0.0";
const GB = 1073741824;
const COOKIE = "zl_session";
const COOKIE_MAX_AGE = 31536000; // یک سال
const ONLINE_WINDOW = 90000; // ۹۰ ثانیه (کمی بیشتر از بازه فلاش)
const FLUSH_INTERVAL = 60000; // هر دقیقه مصرف را در DB بنویس
const MAX_BUFFER = 32 * 1024 * 1024; // سقف بافر صف آپلود
const MAX_WS_BUFFER = 4 * 1024 * 1024; // سقف بافر ارسال به کلاینت
const AUTH_SALT = "ZEUS_LITE_2026";

/* ------------------------------------------------------------------ */
/*  حافظه سراسری (per-isolate)                                        */
/* ------------------------------------------------------------------ */
const traffic = new Map(); // username -> بایت‌های ثبت‌نشده
const trafficLock = new Set();
const loginAttempts = new Map();
let schemaPromise = null;
let cachedPassword = null;

/* ------------------------------------------------------------------ */
/*  ابزارهای عمومی                                                    */
/* ------------------------------------------------------------------ */
const enc = new TextEncoder();
const dec = new TextDecoder();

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
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function toBytes(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return new Uint8Array(0);
}

function concat(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function b64(str) {
  const bytes = enc.encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

async function sha256(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(AUTH_SALT + text));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function cookie(url, value, maxAge) {
  const secure = url.protocol === "https:" ? "; Secure" : "";
  return \`\${COOKIE}=\${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=\${maxAge}\${secure}\`;
}

function readCookie(request) {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === COOKIE) return part.slice(i + 1).trim();
  }
  return "";
}

/* ------------------------------------------------------------------ */
/*  دیتابیس                                                           */
/* ------------------------------------------------------------------ */
function ensureSchema(db) {
  if (!schemaPromise) {
    schemaPromise = (async () => {
      await db
        .prepare(
          \`CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            uuid TEXT NOT NULL,
            limit_gb REAL,
            expiry_days INTEGER,
            ips TEXT,
            connection_type TEXT DEFAULT 'vless',
            tls TEXT,
            port TEXT DEFAULT '443',
            used_gb REAL DEFAULT 0,
            is_active INTEGER DEFAULT 1,
            last_active INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
          )\`,
        )
        .run();
      await db.prepare("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)").run();
      await db.prepare("CREATE INDEX IF NOT EXISTS idx_users_uuid ON users(uuid)").run();
    })().catch((err) => {
      schemaPromise = null;
      throw err;
    });
  }
  return schemaPromise;
}

async function getPassword(db) {
  if (cachedPassword !== null) return cachedPassword;
  const row = await db.prepare("SELECT value FROM settings WHERE key = 'panel_password'").first();
  cachedPassword = row ? row.value : "";
  return cachedPassword;
}

async function setPassword(db, value) {
  await db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('panel_password', ?)").bind(value).run();
  cachedPassword = value;
}

function createdMs(value) {
  if (!value) return 0;
  if (typeof value === "number") return value;
  let s = String(value).trim();
  if (/^\\d+$/.test(s)) return Number(s);
  if (!/[zZ]$|[+-]\\d\\d:?\\d\\d$/.test(s)) s = s.replace(" ", "T") + "Z";
  const t = Date.parse(s);
  return Number.isNaN(t) ? 0 : t;
}

function expiresAt(user) {
  if (!user.expiry_days) return 0;
  const start = createdMs(user.created_at);
  return start ? start + Number(user.expiry_days) * 86400000 : 0;
}

function publicUser(u) {
  const expires = expiresAt(u);
  const last = Number(u.last_active) || 0;
  return {
    username: u.username,
    uuid: u.uuid,
    limit_gb: u.limit_gb === null || u.limit_gb === undefined ? null : Number(u.limit_gb),
    expiry_days: u.expiry_days === null || u.expiry_days === undefined ? null : Number(u.expiry_days),
    expires_at: expires,
    ips: u.ips || "",
    port: String(u.port || "443"),
    used_gb: Number(u.used_gb) || 0,
    is_active: Number(u.is_active) === 0 ? 0 : 1,
    online: last > 0 && Date.now() - last < ONLINE_WINDOW,
  };
}

async function flushTraffic(env, ctx, username) {
  if (!username) return;
  const bytes = traffic.get(username) || 0;
  if (bytes <= 0 || trafficLock.has(username)) return;
  trafficLock.add(username);
  traffic.set(username, 0);
  const task = env.DB
    .prepare("UPDATE users SET used_gb = used_gb + ?, last_active = ? WHERE username = ?")
    .bind(bytes / GB, Date.now(), username)
    .run()
    .then(() => {
      if ((traffic.get(username) || 0) <= 0) traffic.delete(username);
    })
    .catch(() => {
      traffic.set(username, (traffic.get(username) || 0) + bytes);
    })
    .finally(() => trafficLock.delete(username));
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
  else await task;
}

function addTraffic(username, bytes) {
  if (!username || bytes <= 0) return;
  traffic.set(username, (traffic.get(username) || 0) + bytes);
}

/* ------------------------------------------------------------------ */
/*  اعتبارسنجی ورودی                                                  */
/* ------------------------------------------------------------------ */
function normPorts(input) {
  const parts = String(input === undefined || input === null ? "443" : input)
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  const good = parts.filter((p) => /^\\d{1,5}$/.test(p) && Number(p) > 0 && Number(p) < 65536);
  return (good.length ? good : ["443"]).slice(0, 4).join(",");
}

function normIps(input) {
  return String(input || "")
    .split(/[\\s,]+/)
    .map((x) => x.trim())
    .filter((x) => x && /^[A-Za-z0-9._:-]{1,253}$/.test(x))
    .slice(0, 8)
    .join("\\n");
}

function numOrNull(value) {
  if (value === "" || value === null || value === undefined) return null;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

/* ------------------------------------------------------------------ */
/*  لینک اشتراک                                                       */
/* ------------------------------------------------------------------ */
function buildSubscription(user, host) {
  const ports = String(user.port || "443")
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (!ports.length) ports.push("443");

  const hosts = user.ips
    ? String(user.ips)
        .split("\\n")
        .map((x) => x.trim())
        .filter(Boolean)
    : [host];
  if (!hosts.length) hosts.push(host);

  const uuid = user.uuid;
  const path = encodeURIComponent("/ws");
  const used = Number(user.used_gb) || 0;
  const limit = Number(user.limit_gb) || 0;
  const remaining = limit ? Math.max(0, limit - used) : 0;
  const expire = expiresAt(user);
  const days = expire ? Math.max(0, Math.ceil((expire - Date.now()) / 86400000)) : 0;
  const label = limit ? \`\${remaining.toFixed(2)}GB\` : "∞";
  const links = [];

  hosts.forEach((ip) => {
    const target = ip.includes(":") ? "[" + ip + "]" : ip;
    ports.forEach((port) => {
      const tls = ["443", "2053", "2083", "2087", "2096", "8443"].includes(port);
      const remark = \`ZEUS-Lite | \${user.username} | \${label}\${expire ? \` | \${days}d\` : ""}\`;
      const query = [
        "encryption=none",
        \`security=\${tls ? "tls" : "none"}\`,
        "type=ws",
        \`host=\${host}\`,
        \`path=\${path}\`,
        tls ? "sni=" + host : "",
        tls ? "fp=chrome" : "",
      ]
        .filter(Boolean)
        .join("&");
      links.push(\`vless://\${uuid}@\${target}:\${port}?\${query}#\${encodeURIComponent(remark)}\`);
    });
  });

  const body = ["# ZEUS Lite", "# " + new Date().toISOString().slice(0, 10), ...links].join("\\n");
  const total = limit ? Math.floor(limit * GB) : 0;
  const download = Math.floor(used * GB);
  const info = \`upload=0; download=\${download}; total=\${total}; expire=\${expire ? Math.floor(expire / 1000) : 0}\`;
  return new Response(b64(body), {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "no-store",
      "Subscription-Userinfo": info,
    },
  });
}

/* ------------------------------------------------------------------ */
/*  VLESS                                                             */
/* ------------------------------------------------------------------ */
function parseVlessHeader(buf) {
  if (buf.length < 18) return null;
  const version = buf[0];
  const optLen = buf[17];
  const base = 18 + optLen;
  if (buf.length < base + 4) return null;

  const cmd = buf[base];
  const port = (buf[base + 1] << 8) | buf[base + 2];
  const atype = buf[base + 3];
  let off = base + 4;
  let addr = "";

  if (atype === 1) {
    if (buf.length < off + 4) return null;
    addr = \`\${buf[off]}.\${buf[off + 1]}.\${buf[off + 2]}.\${buf[off + 3]}\`;
    off += 4;
  } else if (atype === 2) {
    if (buf.length < off + 1) return null;
    const len = buf[off++];
    if (buf.length < off + len) return null;
    addr = dec.decode(buf.subarray(off, off + len));
    off += len;
  } else if (atype === 3) {
    if (buf.length < off + 16) return null;
    const groups = [];
    for (let i = 0; i < 8; i++) groups.push(((buf[off + i * 2] << 8) | buf[off + i * 2 + 1]).toString(16));
    off += 16;
    addr = groups.join(":");
  } else {
    return null;
  }

  const hex = Array.from(buf.subarray(1, 17), (b) => b.toString(16).padStart(2, "0")).join("");
  const uuid = \`\${hex.slice(0, 8)}-\${hex.slice(8, 12)}-\${hex.slice(12, 16)}-\${hex.slice(16, 20)}-\${hex.slice(20)}\`;
  return { version, uuid, cmd, port, addr, payload: buf.subarray(off) };
}

function isIPv4String(value) {
  const parts = String(value || "").split(".");
  return parts.length === 4 && parts.every((p) => /^\\d{1,3}$/.test(p) && Number(p) <= 255);
}

function isBlockedTarget(addr, port) {
  if (port === 25 || port === 22) return true;
  const a = String(addr).toLowerCase();
  if (a === "localhost" || a === "::1") return true;
  return /^(0\\.|10\\.|127\\.|169\\.254\\.|192\\.168\\.|100\\.(6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.|172\\.(1[6-9]|2\\d|3[01])\\.|fd[0-9a-f]{2}:|fe80:)/.test(a);
}

async function dnsOverHttps(payload) {
  const res = await fetch("https://1.1.1.1/dns-query", {
    method: "POST",
    headers: { "Content-Type": "application/dns-message", Accept: "application/dns-message" },
    body: payload,
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error("dns " + res.status);
  return new Uint8Array(await res.arrayBuffer());
}

// پس‌افت: DNS over TCP (RFC 1035) روی پورت ۵۳ — برای زمانی که DoH در دسترس نیست.
async function dnsOverTcp(query, server) {
  const socket = connect({ hostname: server, port: 53 });
  try {
    await Promise.race([socket.opened, new Promise((_, reject) => setTimeout(() => reject(new Error("dns timeout")), 8000))]);
    const writer = socket.writable.getWriter();
    const framed = new Uint8Array(2 + query.length);
    framed[0] = (query.length >> 8) & 255;
    framed[1] = query.length & 255;
    framed.set(query, 2);
    await writer.write(framed);
    writer.releaseLock();

    const reader = socket.readable.getReader();
    let buf = new Uint8Array(0);
    while (true) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      buf = concat(buf, value);
      if (buf.length >= 2 && buf.length >= 2 + ((buf[0] << 8) | buf[1])) break;
    }
    try {
      reader.releaseLock();
    } catch (e) {}
    if (buf.length < 2) throw new Error("empty dns reply");
    const len = (buf[0] << 8) | buf[1];
    return buf.subarray(2, 2 + len);
  } finally {
    try {
      socket.close();
    } catch (e) {}
  }
}

async function handleVless(request, env, ctx) {
  try {
    await ensureSchema(env.DB);
  } catch (err) {
    return new Response("Database unavailable", { status: 500 });
  }

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  const state = {
    closed: false,
    buffer: new Uint8Array(0),
    parsed: false,
    user: null,
    username: "",
    version: 0,
    socket: null,
    writer: null,
    chain: Promise.resolve(),
    queued: 0,
    pending: [],
    up: 0,
    down: 0,
    limitBytes: 0,
    baseBytes: 0,
    timer: 0,
  };

  const overQuota = () => state.limitBytes > 0 && state.baseBytes + state.up + state.down > state.limitBytes;

  const shutdown = () => {
    if (state.closed) return;
    state.closed = true;
    if (state.timer) clearTimeout(state.timer);
    try {
      state.socket && state.socket.close();
    } catch (e) {}
    try {
      server.close();
    } catch (e) {}
    if (state.username) flushTraffic(env, ctx, state.username);
  };

  const scheduleFlush = () => {
    if (state.closed) return;
    state.timer = setTimeout(async () => {
      if (state.closed) return;
      await flushTraffic(env, ctx, state.username);
      scheduleFlush();
    }, FLUSH_INTERVAL);
  };

  const queueWrite = (chunk) => {
    if (state.closed || !chunk.length) return;
    state.queued += chunk.length;
    if (state.queued > MAX_BUFFER) {
      shutdown();
      return;
    }
    state.chain = state.chain
      .then(async () => {
        state.queued -= chunk.length;
        if (state.closed || !state.writer) return;
        await state.writer.write(chunk);
      })
      .catch(() => shutdown());
  };

  const send = (chunk) => {
    if (state.closed || server.readyState !== WebSocket.OPEN) return;
    try {
      server.send(chunk);
    } catch (e) {
      shutdown();
    }
  };

  const readLoop = async (socket) => {
    const reader = socket.readable.getReader();
    let stalls = 0;
    try {
      while (!state.closed) {
        const { done, value } = await reader.read();
        if (done || !value || !value.byteLength) break;
        state.down += value.byteLength;
        addTraffic(state.username, value.byteLength);
        if (overQuota()) break;
        while (server.bufferedAmount > MAX_WS_BUFFER && !state.closed && stalls < 400) {
          stalls++;
          await sleep(25);
        }
        stalls = 0;
        send(value);
      }
    } catch (e) {
      // اتصال مقصد قطع شد
    } finally {
      try {
        reader.releaseLock();
      } catch (e) {}
      shutdown();
    }
  };

  const respondDns = async (header, payload) => {
    let answer = null;
    try {
      answer = await dnsOverHttps(payload);
    } catch (e) {
      try {
        answer = await dnsOverTcp(payload, isIPv4String(header.addr) ? header.addr : "1.1.1.1");
      } catch (e2) {
        console.error("dns error:", e && e.message, "/", e2 && e2.message);
      }
    }
    if (answer && answer.length) {
      const out = new Uint8Array(2 + answer.length);
      out[0] = header.version;
      out[1] = 0;
      out.set(answer, 2);
      state.down += out.length;
      addTraffic(state.username, out.length);
      send(out);
    }
    shutdown();
  };

  const connectUpstream = async (header) => {
    let socket;
    try {
      socket = connect({ hostname: header.addr, port: header.port });
      state.socket = socket;
      await Promise.race([
        socket.opened,
        new Promise((_, reject) => setTimeout(() => reject(new Error("connect timeout")), 10000)),
      ]);
    } catch (e) {
      shutdown();
      return;
    }
    if (state.closed) return;

    try {
      state.writer = socket.writable.getWriter();
    } catch (e) {
      shutdown();
      return;
    }

    // هدر پاسخ VLESS
    send(new Uint8Array([header.version, 0]));

    // نوشتن داده‌ها با حفظ ترتیب: ابتدا payload هدر، سپس بایت‌های صف‌شده
    if (header.payload.length) queueWrite(header.payload);
    if (state.pending.length) {
      for (const chunk of state.pending) queueWrite(chunk);
      state.pending = [];
    }

    readLoop(socket);

    socket.closed.catch(() => {}).finally(() => {
      if (!state.closed) shutdown();
    });
  };

  const start = async (header) => {
    const now = Date.now();
    let user = null;
    try {
      user = await env.DB.prepare("SELECT * FROM users WHERE uuid = ?").bind(header.uuid).first();
    } catch (e) {
      shutdown();
      return;
    }

    if (!user || Number(user.is_active) === 0) return shutdown();
    if (user.limit_gb && Number(user.used_gb) >= Number(user.limit_gb)) return shutdown();

    const exp = expiresAt(user);
    if (exp && now > exp) {
      ctx.waitUntil(env.DB.prepare("UPDATE users SET is_active = 0 WHERE username = ?").bind(user.username).run().catch(() => {}));
      return shutdown();
    }

    state.user = user;
    state.username = user.username;
    state.version = header.version;
    state.limitBytes = user.limit_gb ? Number(user.limit_gb) * GB : 0;
    state.baseBytes = (Number(user.used_gb) || 0) * GB;

    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(env.DB.prepare("UPDATE users SET last_active = ? WHERE username = ?").bind(now, user.username).run().catch(() => {}));
    }
    scheduleFlush();

    if (header.cmd === 2) {
      if (header.port !== 53) return shutdown();
      return respondDns(header, header.payload);
    }
    if (header.cmd !== 1) return shutdown();
    if (isBlockedTarget(header.addr, header.port)) return shutdown();

    await connectUpstream(header);
  };

  server.addEventListener("message", (event) => {
    if (state.closed) return;
    const data = toBytes(event.data);
    if (!data.length) return;

    state.up += data.length;
    addTraffic(state.username, data.length);
    if (overQuota()) return shutdown();

    if (!state.parsed) {
      state.buffer = concat(state.buffer, data);
      const header = parseVlessHeader(state.buffer);
      if (!header) {
        if (state.buffer.length > 8192) shutdown();
        return;
      }
      state.parsed = true;
      state.buffer = new Uint8Array(0);
      start(header).catch(() => shutdown());
      return;
    }

    if (state.writer) queueWrite(data);
    else if (state.pending.length < 1024) state.pending.push(data);
  });

  server.addEventListener("close", shutdown);
  server.addEventListener("error", shutdown);

  return new Response(null, { status: 101, webSocket: client });
}

/* ------------------------------------------------------------------ */
/*  API پنل                                                           */
/* ------------------------------------------------------------------ */
async function handleApi(request, env, url) {
  const path = url.pathname;
  const method = request.method;
  const db = env.DB;

  if (path === "/api/me" && method === "GET") {
    const hash = await getPassword(db);
    const authed = !hash || readCookie(request) === hash;
    return json({ hasPassword: !!hash, authenticated: authed, version: VERSION });
  }

  if (path === "/api/setup" && method === "POST") {
    if (await getPassword(db)) return json({ error: "رمز عبور قبلاً تنظیم شده است" }, 400);
    const body = await request.json().catch(() => ({}));
    const password = String(body.password || "");
    if (password.length < 6) return json({ error: "رمز عبور باید حداقل ۶ کاراکتر باشد" }, 400);
    const hash = await sha256(password);
    await setPassword(db, hash);
    const res = json({ success: true, version: VERSION });
    res.headers.set("Set-Cookie", cookie(url, hash, COOKIE_MAX_AGE));
    return res;
  }

  if (path === "/api/login" && method === "POST") {
    const ip = request.headers.get("CF-Connecting-IP") || "local";
    const now = Date.now();
    const rec = loginAttempts.get(ip) || { count: 0, at: 0 };
    if (rec.count >= 5 && now - rec.at < 900000) {
      return json({ error: \`تلاش بیش از حد. \${Math.ceil((900000 - (now - rec.at)) / 60000)} دقیقه دیگر تلاش کنید.\` }, 429);
    }
    const body = await request.json().catch(() => ({}));
    const password = String(body.password || "");
    const stored = await getPassword(db);
    if (!stored) return json({ error: "ابتدا رمز عبور را تنظیم کنید" }, 400);
    if ((await sha256(password)) !== stored) {
      rec.count = now - rec.at > 900000 ? 1 : rec.count + 1;
      rec.at = now;
      loginAttempts.set(ip, rec);
      return json({ error: "رمز عبور اشتباه است" }, 401);
    }
    loginAttempts.delete(ip);
    const res = json({ success: true, version: VERSION });
    res.headers.set("Set-Cookie", cookie(url, stored, COOKIE_MAX_AGE));
    return res;
  }

  if (path === "/api/logout" && method === "POST") {
    const res = json({ success: true });
    res.headers.set("Set-Cookie", cookie(url, "", 0));
    return res;
  }

  const hash = await getPassword(db);
  if (!hash) return json({ error: "setup_required" }, 401);
  if (readCookie(request) !== hash) return json({ error: "unauthorized" }, 401);

  if (path === "/api/password" && method === "POST") {
    const body = await request.json().catch(() => ({}));
    if ((await sha256(String(body.current_password || ""))) !== hash) {
      return json({ error: "رمز فعلی اشتباه است" }, 401);
    }
    const next = String(body.new_password || "");
    if (next.length < 6) return json({ error: "رمز جدید باید حداقل ۶ کاراکتر باشد" }, 400);
    const nextHash = await sha256(next);
    await setPassword(db, nextHash);
    const res = json({ success: true });
    res.headers.set("Set-Cookie", cookie(url, nextHash, COOKIE_MAX_AGE));
    return res;
  }

  if (path === "/api/users" && method === "GET") {
    let results = [];
    try {
      ({ results } = await db
        .prepare(
          "SELECT id, username, uuid, limit_gb, expiry_days, ips, port, used_gb, is_active, last_active, created_at FROM users ORDER BY id DESC",
        )
        .all());
    } catch (e) {
      return json({ error: e.message }, 500);
    }
    return json({ users: (results || []).map(publicUser), version: VERSION });
  }

  if (path === "/api/users" && method === "POST") {
    const body = await request.json().catch(() => ({}));
    const username = String(body.username || "").trim();
    if (!/^[A-Za-z0-9_-]{2,32}$/.test(username)) {
      return json({ error: "نام کاربری: ۲ تا ۳۲ کاراکتر انگلیسی، عدد، - یا _" }, 400);
    }
    const exists = await db.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
    if (exists) return json({ error: "این نام کاربری قبلاً ساخته شده است" }, 400);

    const limitGb = numOrNull(body.limit_gb);
    const expiryDays = body.expiry_days === "" || body.expiry_days === undefined ? null : Math.floor(Number(body.expiry_days)) || null;
    const ports = normPorts(body.port);
    const ips = normIps(body.ips);
    const uuid = crypto.randomUUID();

    try {
      await db
        .prepare(
          "INSERT INTO users (username, uuid, limit_gb, expiry_days, ips, port, connection_type, is_active, used_gb) VALUES (?, ?, ?, ?, ?, ?, 'vless', 1, 0)",
        )
        .bind(username, uuid, limitGb, expiryDays, ips || null, ports)
        .run();
    } catch (e) {
      return json({ error: e.message }, 500);
    }
    return json({ success: true, user: { username, uuid } });
  }

  if (path.startsWith("/api/users/")) {
    const username = decodeURIComponent(path.slice("/api/users/".length));
    if (!username) return json({ error: "bad request" }, 400);

    if (method === "DELETE") {
      traffic.delete(username);
      await db.prepare("DELETE FROM users WHERE username = ?").bind(username).run();
      return json({ success: true });
    }

    if (method === "PUT") {
      const body = await request.json().catch(() => ({}));

      if (body.action === "toggle") {
        await db
          .prepare("UPDATE users SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END WHERE username = ?")
          .bind(username)
          .run();
        return json({ success: true });
      }
      if (body.action === "reset") {
        traffic.set(username, 0);
        await db.prepare("UPDATE users SET used_gb = 0, is_active = 1 WHERE username = ?").bind(username).run();
        return json({ success: true });
      }
      if (body.action === "reset_time") {
        await db.prepare("UPDATE users SET created_at = CURRENT_TIMESTAMP, is_active = 1 WHERE username = ?").bind(username).run();
        return json({ success: true });
      }

      const sets = [];
      const values = [];
      if ("limit_gb" in body) {
        sets.push("limit_gb = ?");
        values.push(numOrNull(body.limit_gb));
      }
      if ("expiry_days" in body) {
        const n = body.expiry_days === "" || body.expiry_days === null ? null : Math.floor(Number(body.expiry_days));
        sets.push("expiry_days = ?");
        values.push(Number.isFinite(n) && n > 0 ? n : null);
      }
      if ("port" in body) {
        sets.push("port = ?");
        values.push(normPorts(body.port));
      }
      if ("ips" in body) {
        sets.push("ips = ?");
        values.push(normIps(body.ips) || null);
      }
      if (!sets.length) return json({ error: "تغییری ارسال نشده است" }, 400);
      values.push(username);
      await db.prepare(\`UPDATE users SET \${sets.join(", ")} WHERE username = ?\`).bind(...values).run();
      return json({ success: true });
    }
  }

  return json({ error: "Not Found" }, 404);
}

/* ------------------------------------------------------------------ */
/*  مسیر اشتراک                                                       */
/* ------------------------------------------------------------------ */
async function handleSub(url, env) {
  const name = decodeURIComponent(url.pathname.slice("/sub/".length));
  if (!name) return new Response("Not Found", { status: 404 });
  const user = await env.DB.prepare("SELECT * FROM users WHERE username = ? OR uuid = ?").bind(name, name).first();
  if (!user) return new Response("Not Found", { status: 404 });
  if (user.connection_type && user.connection_type !== "vless") return new Response("Not Found", { status: 404 });
  return buildSubscription(user, url.hostname);
}

/* ------------------------------------------------------------------ */
/*  Worker                                                            */
/* ------------------------------------------------------------------ */
export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);
      const isWebSocket = (request.headers.get("Upgrade") || "").toLowerCase() === "websocket";

      // صفحات عمومی نباید به D1 وابسته باشند؛ ابتدا مسیرهای بدون دیتابیس را پاسخ بده.
      if (isWebSocket) return await handleVless(request, env, ctx);
      if (url.pathname === "/") return Response.redirect(url.origin + "/panel", 302);
      if (url.pathname === "/panel" || url.pathname === "/login") return html(PANEL_HTML);
      if (!url.pathname.startsWith("/api/") && !url.pathname.startsWith("/sub/")) {
        return new Response("Not Found", { status: 404 });
      }

      if (!env || !env.DB) {
        console.error("ZEUS Lite: D1 binding DB is missing");
        return new Response("Database binding DB is not configured", { status: 503 });
      }

      await ensureSchema(env.DB);

      if (url.pathname.startsWith("/api/")) return await handleApi(request, env, url);
      if (url.pathname.startsWith("/sub/")) return await handleSub(url, env);

      return new Response("Not Found", { status: 404 });
    } catch (err) {
      console.error("ZEUS Lite fetch exception:", err && (err.stack || err.message) || err);
      return new Response("Internal Worker Error", {
        status: 500,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
  },
};

/* ------------------------------------------------------------------ */
/*  رابط کاربری (بدون CDN)                                            */
/* ------------------------------------------------------------------ */
const PANEL_HTML = \`<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZEUS Lite</title>
<style>
:root{--bg:#0a0e14;--card:#111823;--card2:#0d131c;--bd:#1f2a39;--tx:#e8eef7;--mut:#8b98ac;--acc:#f5b301;--ok:#2dd4a7;--bad:#f2555a}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{font-family:Vazirmatn,system-ui,-apple-system,Tahoma,sans-serif;background:radial-gradient(900px 500px at 85% -10%,#1a2433 0,var(--bg) 55%);color:var(--tx);min-height:100vh;font-size:14px}
a{color:var(--acc)}
.hidden{display:none!important}
.wrap{max-width:1100px;margin:0 auto;padding:18px 16px 60px}
.hdr{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
.brand{font-size:20px;font-weight:800;letter-spacing:.3px;display:flex;align-items:center;gap:8px}
.brand b{color:var(--acc)}
.pill{font-size:10px;font-weight:600;color:var(--mut);border:1px solid var(--bd);border-radius:999px;padding:3px 8px}
.card{background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--bd);border-radius:14px;padding:16px;margin-bottom:16px;box-shadow:0 8px 24px rgba(0,0,0,.18)}
h1,h2,h3{margin:0 0 10px;font-weight:700}
h2{font-size:15px;color:#cfd9e8}
h3{font-size:15px}
.mut{color:var(--mut)}
.tiny{font-size:11px;color:var(--mut)}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:16px}
.stat{background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--bd);border-radius:12px;padding:12px 14px}
.stat span{display:block;font-size:11px;color:var(--mut);margin-bottom:6px}
.stat b{font-size:19px;font-weight:800}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;align-items:end}
.grid .wide{grid-column:1/-1}
label{display:flex;flex-direction:column;gap:6px;font-size:11px;color:var(--mut)}
input,textarea,button{font-family:inherit;font-size:13px}
input,textarea{width:100%;background:#0a1018;border:1px solid var(--bd);color:var(--tx);border-radius:9px;padding:9px 10px;outline:none;transition:border-color .15s}
input:focus,textarea:focus{border-color:#3a4f6b}
textarea{resize:vertical;min-height:38px}
button{cursor:pointer;border-radius:9px;border:1px solid var(--bd);background:#16202e;color:var(--tx);padding:9px 14px;transition:.15s}
button:hover{border-color:#38506e;background:#1a2637}
button:disabled{opacity:.5;cursor:not-allowed}
button.primary{background:linear-gradient(180deg,#f7c02c,#e0a200);color:#1a1200;border-color:#f5b301;font-weight:700}
button.primary:hover{filter:brightness(1.06)}
button.ghost{background:transparent}
button.danger{color:#ffb4b6;border-color:#4a2529;background:#241216}
button.sm{padding:5px 9px;font-size:11px;border-radius:7px}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px}
.row.end{justify-content:flex-end}
.table-wrap{overflow-x:auto;margin:0 -6px}
table{width:100%;border-collapse:collapse;min-width:720px}
th,td{text-align:right;padding:10px 8px;border-bottom:1px solid #172130;vertical-align:middle}
th{font-size:10px;color:var(--mut);font-weight:600;white-space:nowrap}
tr:last-child td{border-bottom:none}
.uname{font-weight:700;font-size:13px}
.uuid{font-size:10px;color:#5f6f85;direction:ltr;text-align:right;font-family:ui-monospace,Consolas,monospace}
.badge{display:inline-flex;align-items:center;gap:5px;font-size:10px;padding:3px 8px;border-radius:999px;border:1px solid var(--bd);color:var(--mut);white-space:nowrap}
.badge.on{color:var(--ok);border-color:#164a3d;background:#0c2a23}
.badge.off{color:var(--bad);border-color:#4a2226;background:#241013}
.dot{width:6px;height:6px;border-radius:50%;background:currentColor;display:inline-block}
.bar{height:5px;background:#1a2432;border-radius:999px;overflow:hidden;margin-top:5px;min-width:70px}
.bar i{display:block;height:100%;background:linear-gradient(90deg,#2dd4a7,#f5b301);border-radius:999px}
.usage{font-size:11px;color:var(--mut);direction:ltr;text-align:right;white-space:nowrap}
.acts{display:flex;gap:5px;flex-wrap:wrap}
.auth{max-width:380px;margin:12vh auto 0;padding:26px}
.auth h1{font-size:24px;text-align:center}
.auth p{text-align:center;color:var(--mut);font-size:12px;line-height:1.9}
.auth form{display:flex;flex-direction:column;gap:10px;margin-top:16px}
.err{color:var(--bad);font-size:12px;min-height:18px;text-align:center;margin:8px 0 0}
.center{text-align:center;color:var(--mut);padding:40px}
dialog{border:1px solid var(--bd);border-radius:14px;background:var(--card);color:var(--tx);padding:0;width:min(420px,92vw)}
dialog::backdrop{background:rgba(0,0,0,.65);backdrop-filter:blur(2px)}
dialog form{padding:20px;display:flex;flex-direction:column;gap:12px}
#toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:#16202e;border:1px solid #33445c;color:var(--tx);padding:10px 16px;border-radius:10px;font-size:12px;opacity:0;pointer-events:none;transition:opacity .2s;z-index:50;max-width:90vw;text-align:center}
#toast.show{opacity:1}
@media(max-width:760px){
  .stats{grid-template-columns:repeat(2,1fr)}
  .grid{grid-template-columns:1fr 1fr}
  .grid .wide{grid-column:1/-1}
  .wrap{padding:14px 10px 50px}
  .table-wrap{overflow:visible}
  table{min-width:0}
  thead{display:none}
  tbody tr{display:grid;grid-template-columns:1fr 1fr;gap:4px 14px;padding:12px 2px;border-bottom:1px solid #172130}
  tbody td{border:0;padding:2px 0;display:flex;align-items:center;justify-content:space-between;gap:8px}
  tbody td::before{color:var(--mut);font-size:10px}
  tbody td:nth-child(1){grid-column:1/-1;display:block}
  tbody td:nth-child(1)::before{content:none}
  tbody td:nth-child(2)::before{content:"وضعیت"}
  tbody td:nth-child(3)::before{content:"مصرف"}
  tbody td:nth-child(4)::before{content:"انقضا"}
  tbody td:nth-child(5)::before{content:"اتصال"}
  tbody td:nth-child(6){grid-column:1/-1}
  tbody td:nth-child(6)::before{content:none}
  .acts{width:100%}
  .acts button{flex:1}
}
</style>
</head>
<body>
<div id="boot" class="center">در حال بارگذاری…</div>

<div id="auth" class="card auth hidden">
  <h1>⚡ ZEUS <b style="color:var(--acc)">Lite</b></h1>
  <p id="auth-sub">برای ورود رمز عبور را وارد کنید</p>
  <form id="auth-form">
    <input id="pw" type="password" placeholder="رمز عبور" autocomplete="current-password" required>
    <input id="pw2" type="password" placeholder="تکرار رمز عبور" class="hidden" autocomplete="new-password">
    <button class="primary" id="auth-btn" type="submit">ورود</button>
  </form>
  <p class="err" id="auth-err"></p>
  <p class="tiny" style="text-align:center">نسخه <span id="ver">—</span> • بدون CDN و وابستگی</p>
</div>

<div id="dash" class="wrap hidden">
  <header class="hdr">
    <div class="brand">⚡ ZEUS <b>Lite</b> <span class="pill" id="ver2">v—</span></div>
    <div class="row" style="gap:8px">
      <button class="ghost sm" id="refresh">↻ بروزرسانی</button>
      <button class="ghost sm" id="changepw">رمز</button>
      <button class="ghost sm" id="logout">خروج</button>
    </div>
  </header>

  <div class="stats">
    <div class="stat"><span>کاربران</span><b id="s-users">0</b></div>
    <div class="stat"><span>آنلاین</span><b id="s-online" style="color:var(--ok)">0</b></div>
    <div class="stat"><span>فعال</span><b id="s-active">0</b></div>
    <div class="stat"><span>مصرف کل</span><b id="s-traffic">0</b></div>
  </div>

  <section class="card">
    <h2>افزودن کاربر</h2>
    <form id="create-form" class="grid">
      <label>نام کاربری<input id="c_user" required pattern="[A-Za-z0-9_-]{2,32}" placeholder="ali_01" autocomplete="off"></label>
      <label>حجم (GB)<input id="c_gb" type="number" min="0" step="0.1" placeholder="نامحدود"></label>
      <label>مدت (روز)<input id="c_days" type="number" min="0" step="1" placeholder="نامحدود"></label>
      <label>پورت‌ها<input id="c_port" value="443" placeholder="443,8443"></label>
      <label class="wide">آی‌پی / دامنه (اختیاری، هر خط یک مورد)<textarea id="c_ips" rows="2" placeholder="104.16.x.x"></textarea></label>
      <button class="primary" type="submit" style="grid-column:1/-1">ساخت کاربر</button>
    </form>
  </section>

  <section class="card">
    <div class="row" style="margin-bottom:6px"><h2>کاربران</h2><span class="tiny" id="count"></span></div>
    <div class="table-wrap">
      <table>
        <thead><tr>
          <th>کاربر</th><th>وضعیت</th><th>مصرف</th><th>انقضا</th><th>اتصال</th><th>عملیات</th>
        </tr></thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
    <p class="mut small hidden" id="empty" style="text-align:center;padding:18px 0">هنوز کاربری ساخته نشده است.</p>
  </section>
</div>

<dialog id="edit-dialog">
  <form id="edit-form">
    <h3>ویرایش <span id="e_name" style="color:var(--acc)"></span></h3>
    <label>حجم (GB)<input id="e_gb" type="number" min="0" step="0.1" placeholder="نامحدود"></label>
    <label>مدت (روز)<input id="e_days" type="number" min="0" step="1" placeholder="نامحدود"></label>
    <label>پورت‌ها<input id="e_port"></label>
    <label>آی‌پی / دامنه<textarea id="e_ips" rows="2"></textarea></label>
    <div class="row end" style="margin-top:4px">
      <button type="button" class="ghost" id="e_cancel">انصراف</button>
      <button type="submit" class="primary">ذخیره</button>
    </div>
  </form>
</dialog>

<dialog id="pw-dialog">
  <form id="pw-form">
    <h3>تغییر رمز عبور</h3>
    <label>رمز فعلی<input id="p_cur" type="password" required autocomplete="current-password"></label>
    <label>رمز جدید<input id="p_new" type="password" required minlength="6" autocomplete="new-password"></label>
    <label>تکرار رمز جدید<input id="p_new2" type="password" required autocomplete="new-password"></label>
    <div class="row end" style="margin-top:4px">
      <button type="button" class="ghost" id="p_cancel">انصراف</button>
      <button type="submit" class="primary">ذخیره</button>
    </div>
  </form>
</dialog>

<div id="toast"></div>

<script>
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var state = { users: [], mode: 'login', edit: null };

  function toast(msg, bad) {
    var t = $('toast');
    t.textContent = msg;
    t.style.borderColor = bad ? '#5a2a2e' : '#33445c';
    t.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.classList.remove('show'); }, 2600);
  }

  async function api(path, opts) {
    opts = opts || {};
    opts.headers = { 'Content-Type': 'application/json' };
    var res = await fetch(path, opts);
    var data = {};
    try { data = await res.json(); } catch (e) {}
    if (!res.ok) throw new Error(data.error || ('خطا ' + res.status));
    return data;
  }

  function fmtGB(n) {
    n = Number(n) || 0;
    if (n === 0) return '0';
    if (n < 1) return (n * 1024).toFixed(0) + ' MB';
    return n.toFixed(2) + ' GB';
  }

  function daysLeft(u) {
    if (!u.expires_at) return null;
    return Math.ceil((u.expires_at - Date.now()) / 86400000);
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function showAuth(isSetup) {
    state.mode = isSetup ? 'setup' : 'login';
    $('boot').classList.add('hidden');
    $('dash').classList.add('hidden');
    $('auth').classList.remove('hidden');
    $('pw2').classList.toggle('hidden', !isSetup);
    $('auth-sub').textContent = isSetup ? 'برای شروع یک رمز عبور تعیین کنید' : 'برای ورود رمز عبور را وارد کنید';
    $('auth-btn').textContent = isSetup ? 'تنظیم رمز و ورود' : 'ورود';
    $('pw').focus();
  }

  async function loadUsers() {
    var data = await api('/api/users');
    state.users = data.users || [];
    render();
  }

  function render() {
    var users = state.users;
    var online = users.filter(function (u) { return u.online; }).length;
    var active = users.filter(function (u) { return u.is_active; }).length;
    var total = users.reduce(function (s, u) { return s + (u.used_gb || 0); }, 0);
    $('s-users').textContent = users.length;
    $('s-online').textContent = online;
    $('s-active').textContent = active;
    $('s-traffic').textContent = fmtGB(total);
    $('count').textContent = users.length ? users.length + ' کاربر' : '';
    $('empty').classList.toggle('hidden', users.length > 0);

    var tbody = $('tbody');
    tbody.textContent = '';

    users.forEach(function (u) {
      var tr = document.createElement('tr');

      var tdUser = el('td');
      tdUser.appendChild(el('div', 'uname', u.username));
      tdUser.appendChild(el('div', 'uuid', (u.uuid || '').slice(0, 13) + '…'));

      var tdStatus = el('td');
      var badge = el('span', 'badge ' + (!u.is_active ? 'off' : (u.online ? 'on' : '')));
      badge.appendChild(el('span', 'dot'));
      badge.appendChild(document.createTextNode(!u.is_active ? 'غیرفعال' : (u.online ? 'آنلاین' : 'آفلاین')));
      tdStatus.appendChild(badge);

      var tdUse = el('td');
      var pct = u.limit_gb ? Math.min(100, (u.used_gb / u.limit_gb) * 100) : 0;
      var wrap = el('div');
      wrap.appendChild(el('div', 'usage', fmtGB(u.used_gb) + (u.limit_gb ? ' / ' + fmtGB(u.limit_gb) : ' / ∞')));
      var bar = el('div', 'bar');
      var fill = document.createElement('i');
      fill.style.width = pct + '%';
      bar.appendChild(fill);
      wrap.appendChild(bar);
      tdUse.appendChild(wrap);

      var d = daysLeft(u);
      var tdExp = el('td', 'usage', d === null ? '∞' : (d > 0 ? d + ' روز' : 'منقضی'));
      if (d !== null && d <= 0) tdExp.style.color = 'var(--bad)';

      var tdConn = el('td', 'usage', u.port + (u.ips ? ' • ' + u.ips.split('\\\\n').length + ' IP' : ''));

      var tdActs = el('td');
      var acts = el('div', 'acts');
      [
        ['copy', 'ساب', ''],
        ['edit', 'ویرایش', ''],
        ['toggle', u.is_active ? 'خاموش' : 'روشن', ''],
        ['reset', 'ریست', ''],
        ['del', 'حذف', 'danger'],
      ].forEach(function (a) {
        var b = el('button', 'sm ' + a[2], a[1]);
        b.type = 'button';
        b.dataset.act = a[0];
        b.dataset.user = u.username;
        acts.appendChild(b);
      });
      tdActs.appendChild(acts);

      tr.appendChild(tdUser);
      tr.appendChild(tdStatus);
      tr.appendChild(tdUse);
      tr.appendChild(tdExp);
      tr.appendChild(tdConn);
      tr.appendChild(tdActs);
      tbody.appendChild(tr);
    });
  }

  function subLink(username) {
    return location.origin + '/sub/' + encodeURIComponent(username);
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    ta.remove();
    return Promise.resolve();
  }

  async function boot() {
    try {
      var me = await api('/api/me');
      $('ver').textContent = me.version;
      $('ver2').textContent = 'v' + me.version;
      if (!me.hasPassword) return showAuth(true);
      if (!me.authenticated) return showAuth(false);
      await enterDash();
    } catch (e) {
      $('boot').textContent = 'خطا: ' + e.message;
    }
  }

  async function enterDash() {
    $('boot').classList.add('hidden');
    $('auth').classList.add('hidden');
    $('dash').classList.remove('hidden');
    await loadUsers();
  }

  $('auth-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    var err = $('auth-err');
    err.textContent = '';
    var pw = $('pw').value;
    if (state.mode === 'setup' && pw !== $('pw2').value) {
      err.textContent = 'تکرار رمز عبور مطابقت ندارد';
      return;
    }
    var btn = $('auth-btn');
    btn.disabled = true;
    try {
      await api(state.mode === 'setup' ? '/api/setup' : '/api/login', {
        method: 'POST',
        body: JSON.stringify({ password: pw }),
      });
      await enterDash();
    } catch (e2) {
      err.textContent = e2.message;
    } finally {
      btn.disabled = false;
    }
  });

  $('logout').addEventListener('click', async function () {
    try { await api('/api/logout', { method: 'POST' }); } catch (e) {}
    showAuth(false);
  });

  $('refresh').addEventListener('click', function () {
    loadUsers().then(function () { toast('بروزرسانی شد'); }).catch(function (e) { toast(e.message, true); });
  });

  $('create-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    var body = {
      username: $('c_user').value.trim(),
      limit_gb: $('c_gb').value.trim(),
      expiry_days: $('c_days').value.trim(),
      port: $('c_port').value.trim(),
      ips: $('c_ips').value.trim(),
    };
    try {
      await api('/api/users', { method: 'POST', body: JSON.stringify(body) });
      toast('کاربر ساخته شد');
      $('create-form').reset();
      $('c_port').value = '443';
      await loadUsers();
    } catch (e2) {
      toast(e2.message, true);
    }
  });

  $('tbody').addEventListener('click', async function (e) {
    var btn = e.target.closest('button[data-act]');
    if (!btn) return;
    var username = btn.dataset.user;
    var act = btn.dataset.act;
    var url = '/api/users/' + encodeURIComponent(username);

    if (act === 'copy') {
      await copyText(subLink(username));
      toast('لینک ساب کپی شد');
      return;
    }
    if (act === 'edit') {
      var u = state.users.find(function (x) { return x.username === username; });
      if (!u) return;
      state.edit = username;
      $('e_name').textContent = username;
      $('e_gb').value = u.limit_gb === null ? '' : u.limit_gb;
      $('e_days').value = u.expiry_days === null ? '' : u.expiry_days;
      $('e_port').value = u.port;
      $('e_ips').value = u.ips;
      $('edit-dialog').showModal();
      return;
    }
    if (act === 'del') {
      if (!confirm('کاربر «' + username + '» حذف شود؟')) return;
      try {
        await api(url, { method: 'DELETE' });
        toast('کاربر حذف شد');
        await loadUsers();
      } catch (e2) { toast(e2.message, true); }
      return;
    }
    if (act === 'toggle' || act === 'reset') {
      try {
        await api(url, { method: 'PUT', body: JSON.stringify({ action: act }) });
        toast(act === 'reset' ? 'مصرف صفر شد' : 'وضعیت تغییر کرد');
        await loadUsers();
      } catch (e2) { toast(e2.message, true); }
    }
  });

  $('edit-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    try {
      await api('/api/users/' + encodeURIComponent(state.edit), {
        method: 'PUT',
        body: JSON.stringify({
          limit_gb: $('e_gb').value.trim(),
          expiry_days: $('e_days').value.trim(),
          port: $('e_port').value.trim(),
          ips: $('e_ips').value.trim(),
        }),
      });
      $('edit-dialog').close();
      toast('ذخیره شد');
      await loadUsers();
    } catch (e2) { toast(e2.message, true); }
  });

  $('e_cancel').addEventListener('click', function () { $('edit-dialog').close(); });

  $('changepw').addEventListener('click', function () {
    $('pw-form').reset();
    $('pw-dialog').showModal();
  });

  $('p_cancel').addEventListener('click', function () { $('pw-dialog').close(); });

  $('pw-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    if ($('p_new').value !== $('p_new2').value) return toast('تکرار رمز جدید مطابقت ندارد', true);
    try {
      await api('/api/password', {
        method: 'POST',
        body: JSON.stringify({ current_password: $('p_cur').value, new_password: $('p_new').value }),
      });
      $('pw-dialog').close();
      toast('رمز عبور تغییر کرد');
    } catch (e2) { toast(e2.message, true); }
  });

  boot();
})();
<\/script>
</body>
</html>\`;
`;

// deployer/src/index.js
var DEPLOYER_VERSION = "1.0.0";
var DEFAULT_API = "https://api.cloudflare.com/client/v4";
var ACCOUNT_RE = /^[0-9a-f]{32}$/i;
var NAME_RE = /^[a-z0-9][a-z0-9-]{0,51}[a-z0-9]$/;
var json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extra
  }
});
var html = (body) => new Response(body, {
  headers: {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
  }
});
var sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
var apiBase = (env) => env && env.CF_API_BASE || DEFAULT_API;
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
async function cf(env, token, path, init = {}) {
  const headers = { Authorization: "Bearer " + token };
  const opts = { method: init.method || "GET", headers };
  if (init.body !== void 0) {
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
    const msg = (data.errors || []).map((e) => e.message).filter(Boolean).join(" | ") || text.slice(0, 200) || "HTTP " + res.status;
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
    body: JSON.stringify({ subdomain: "zeus-" + randomId(7) })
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
      body: JSON.stringify({ name: dbName })
    });
    return { id: db.uuid, name: db.name || dbName, created: true };
  } catch (err) {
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
    bindings: [{ type: "d1", name: "DB", id: dbId }]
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
        body: JSON.stringify({ enabled: true, previews_enabled: false })
      });
      return;
    } catch (err) {
      lastError = err;
      if (attempt === 2) throw err;
      await sleep(1e3);
    }
  }
  throw lastError || new Error("subdomain enable failed");
}
async function handleApi(request, env, url) {
  const path = url.pathname;
  if (request.method !== "POST") return json({ error: "Method Not Allowed" }, 405);
  const body = await request.json().catch(() => ({}));
  const token = String(body.token || "").replace(/^Bearer\s+/i, "").trim();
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
        status: verify && verify.status || "active",
        accounts,
        accountsError,
        liteVersion: LITE_VERSION,
        deployerVersion: DEPLOYER_VERSION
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
    const name = String(body.name || "").trim().toLowerCase();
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
        liteVersion: LITE_VERSION
      });
    }
  } catch (err) {
    const status = err.status === 401 || err.status === 403 ? 403 : 400;
    return json({ error: friendly(err.message, err.code), detail: err.message, code: err.code || null }, status);
  }
  return json({ error: "Not Found" }, 404);
}
var index_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      return handleApi(request, env, url);
    }
    if (request.method !== "GET") return new Response("Method Not Allowed", { status: 405 });
    return html(WIZARD_HTML.replaceAll("{{V}}", DEPLOYER_VERSION).replaceAll("{{LITE}}", LITE_VERSION));
  }
};
var WIZARD_HTML = `<!DOCTYPE html>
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
<\/script>
</body>
</html>`;
export {
  index_default as default
};
