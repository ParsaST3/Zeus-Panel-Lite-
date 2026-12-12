/**
 * ZEUS Lite — smoke test
 * پیش‌نیاز: npx wrangler dev --port 8799
 * اجرا:    node test/smoke.mjs
 */
const BASE = process.env.BASE || "http://127.0.0.1:8799";
const PASSWORD = process.env.TEST_PASSWORD || "test123456";

let cookie = "";
let passed = 0;

function ok(name, cond, extra = "") {
  if (!cond) {
    console.error(`  ✗ ${name}${extra ? " — " + extra : ""}`);
    process.exitCode = 1;
    throw new Error("test failed: " + name);
  }
  passed++;
  console.log(`  ✓ ${name}`);
}

async function call(path, opts = {}) {
  const res = await fetch(BASE + path, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(cookie ? { Cookie: cookie } : {}), ...(opts.headers || {}) },
    redirect: "manual",
  });
  const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  for (const c of setCookies) {
    const m = c.match(/^zl_session=([^;]*)/);
    if (m) cookie = m[1] ? "zl_session=" + m[1] : "";
  }
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {}
  return { res, text, data };
}

function vlessHeader(uuid, cmd, port, addr, payload = new Uint8Array(0)) {
  const hex = uuid.replace(/-/g, "");
  const parts = [0];
  for (let i = 0; i < 16; i++) parts.push(parseInt(hex.slice(i * 2, i * 2 + 2), 16));
  parts.push(0, cmd, (port >> 8) & 255, port & 255);
  if (/^\d+\.\d+\.\d+\.\d+$/.test(addr)) {
    parts.push(1, ...addr.split(".").map(Number));
  } else {
    const b = new TextEncoder().encode(addr);
    parts.push(2, b.length, ...b);
  }
  const out = new Uint8Array(parts.length + payload.length);
  out.set(parts, 0);
  out.set(payload, parts.length);
  return out;
}

function dnsQuery(domain) {
  const labels = domain.split(".").flatMap((l) => {
    const b = new TextEncoder().encode(l);
    return [b.length, ...b];
  });
  const q = new Uint8Array(12 + labels.length + 1 + 4);
  const dv = new DataView(q.buffer);
  dv.setUint16(0, 0x1234);
  dv.setUint16(2, 0x0100);
  dv.setUint16(4, 1);
  q.set(labels, 12);
  q[12 + labels.length] = 0;
  dv.setUint16(13 + labels.length, 1); // A
  dv.setUint16(15 + labels.length, 1); // IN
  return q;
}

function wsRoundtrip(header, needle, timeoutMs = 20000, splitAt = 0) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(BASE.replace(/^http/, "ws") + "/ws");
    ws.binaryType = "arraybuffer";
    const chunks = [];
    let done = false;
    const timer = setTimeout(() => fail(new Error("timeout")), timeoutMs);
    const fail = (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        ws.close();
      } catch {}
      reject(err);
    };
    const succeed = (buf) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        ws.close();
      } catch {}
      resolve(buf);
    };
    ws.onopen = () => {
      if (splitAt > 0 && splitAt < header.length) {
        ws.send(header.subarray(0, splitAt));
        setTimeout(() => ws.send(header.subarray(splitAt)), 80);
      } else {
        ws.send(header);
      }
    };
    ws.onmessage = (ev) => {
      chunks.push(new Uint8Array(ev.data));
      const all = Buffer.concat(chunks.map((c) => Buffer.from(c)));
      if (needle(all)) succeed(all);
    };
    ws.onerror = () => fail(new Error("websocket error"));
    ws.onclose = () => {
      if (done) return;
      const all = Buffer.concat(chunks.map((c) => Buffer.from(c)));
      if (needle(all)) succeed(all);
      else fail(new Error("closed early (" + all.length + " bytes)"));
    };
  });
}

async function main() {
  console.log("ZEUS Lite smoke test → " + BASE);

  const me0 = await call("/api/me");
  ok("GET /api/me", me0.res.status === 200 && me0.data.version);

  if (!me0.data.hasPassword) {
    const setup = await call("/api/setup", { method: "POST", body: JSON.stringify({ password: PASSWORD }) });
    ok("setup password", setup.res.status === 200 && !!cookie);
  } else {
    const login = await call("/api/login", { method: "POST", body: JSON.stringify({ password: PASSWORD }) });
    ok("login", login.res.status === 200 && !!cookie, login.text.slice(0, 80));
  }

  const panel = await call("/api/users");
  ok("authorized users list", panel.res.status === 200 && Array.isArray(panel.data.users));

  const anon = await fetch(BASE + "/api/users");
  ok("unauthorized blocked", anon.status === 401);

  const html = await (await fetch(BASE + "/panel")).text();
  ok("panel html", html.includes("ZEUS") && html.includes("create-form"));

  const username = "smoke_" + Date.now().toString(36);
  const created = await call("/api/users", {
    method: "POST",
    body: JSON.stringify({ username, limit_gb: 1, expiry_days: 30, port: "443,8443", ips: "" }),
  });
  ok("create user", created.res.status === 200, created.text.slice(0, 120));

  let list = await call("/api/users");
  const user = list.data.users.find((u) => u.username === username);
  ok("user listed", !!user && /^[0-9a-f-]{36}$/.test(user.uuid));
  const uuid = user.uuid;

  const edited = await call("/api/users/" + username, {
    method: "PUT",
    body: JSON.stringify({ limit_gb: 2, expiry_days: 10, port: "443", ips: "1.1.1.1\n8.8.8.8" }),
  });
  ok("edit user", edited.res.status === 200);

  const sub = await call("/sub/" + username);
  const decoded = Buffer.from(sub.text, "base64").toString("utf8");
  ok("subscription base64", sub.res.status === 200 && decoded.includes("vless://" + uuid));
  ok("subscription links count", (decoded.match(/vless:\/\//g) || []).length >= 2);
  ok("subscription userinfo", (sub.res.headers.get("subscription-userinfo") || "").includes("total="));

  const subByUuid = await call("/sub/" + uuid);
  ok("subscription by uuid", subByUuid.res.status === 200);

  try {
    console.log("  … تست عبور TCP به example.com:80");
    const payload = new TextEncoder().encode("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    const header = vlessHeader(uuid, 1, 80, "example.com", payload);
    const buf = await wsRoundtrip(header, (b) => b.includes(Buffer.from("HTTP/1.1")));
    ok("vless tcp proxy", buf[0] === 0 && buf[1] === 0 && buf.includes(Buffer.from("HTTP/1.1")));

    const split = vlessHeader(uuid, 1, 80, "example.com", new TextEncoder().encode("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"));
    const buf2 = await wsRoundtrip(split, (b) => b.includes(Buffer.from("HTTP/1.1")), 20000, 12);
    ok("vless split header", buf2[0] === 0 && buf2[1] === 0 && buf2.includes(Buffer.from("HTTP/1.1")));
  } catch (err) {
    console.warn("  ! vless tcp test skipped/failed: " + err.message);
    process.exitCode = 1;
  }

  try {
    console.log("  … تست DNS روی DoH");
    const q = dnsQuery("example.com");
    const header = vlessHeader(uuid, 2, 53, "8.8.8.8", q);
    const buf = await wsRoundtrip(header, (b) => b.length > 40);
    const dnsRes = buf.subarray(2);
    ok("vless dns", buf[0] === 0 && buf[1] === 0 && dnsRes.readUInt16BE(4) >= 1);
  } catch (err) {
    console.warn("  ! dns test skipped/failed: " + err.message);
    process.exitCode = 1;
  }

  await new Promise((r) => setTimeout(r, 2000));
  list = await call("/api/users");
  const accounted = list.data.users.find((u) => u.username === username);
  ok("traffic accounted", accounted && accounted.used_gb > 0, accounted ? String(accounted.used_gb) : "missing");

  const del = await call("/api/users/" + username, { method: "DELETE" });
  ok("delete user", del.res.status === 200);

  list = await call("/api/users");
  ok("user removed", !list.data.users.some((u) => u.username === username));

  console.log(`\n${passed} tests passed${process.exitCode ? " (with failures)" : ""}`);
}

main().catch((err) => {
  console.error("\nFAILED: " + err.message);
  process.exit(1);
});
