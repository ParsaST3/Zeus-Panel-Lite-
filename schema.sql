-- ZEUS Lite schema (Cloudflare D1)
-- اجرای دستی اختیاری است؛ Worker خودش در اولین درخواست جدول‌ها را می‌سازد.
--   npx wrangler d1 execute zeus-lite --remote --file=./schema.sql

CREATE TABLE IF NOT EXISTS users (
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
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_uuid ON users(uuid);
