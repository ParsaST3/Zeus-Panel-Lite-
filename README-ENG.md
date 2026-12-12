# ⚡ ZEUS Lite

**A lightweight VLESS-over-WebSocket VPN panel powered by Cloudflare Workers and D1.**

ZEUS Lite is a simplified and rewritten version of ZEUS PANEL, designed to run on Cloudflare Workers with D1 as its database.

The project combines a VLESS proxy, a Persian RTL administration dashboard, user and subscription management, and an automated deployment wizard in a lightweight architecture.

## ✨ Features

- VLESS over WebSocket (TCP)
- IPv4, IPv6 and domain support
- DNS over HTTPS (Cloudflare) with automatic TCP fallback
- Persian administration dashboard with RTL support
- Responsive interface with dark mode
- User management (create, edit, activate, deactivate and delete)
- Traffic limits (GB) and expiration limits (days)
- Live quota enforcement during active connections
- Subscription links with `Subscription-Userinfo`
- Custom ports and destination addresses per user
- Secure password hashing using SHA-256 and Salt
- HttpOnly authentication cookies
- Automatic D1 table initialization
- Automated Cloudflare deployment wizard

## 📸 Screenshots

| Dashboard | Login |
|---|---|
| ![Dashboard](./preview-dashboard.png) | ![Login](./preview-login.png) |

**Mobile interface**

![Mobile Dashboard](./preview-mobile.png)

## 📉 ZEUS Lite vs Original

| Feature | Original ZEUS | ZEUS Lite |
|---|---|---|
| Worker source | `zeus.js` (~501 KB) | `src/index.js` (~50 KB) |
| Deployment wizard | Separate services | Lightweight standalone Worker |
| Source code | ~6,139 lines | ~1,229 lines |
| Dependencies | Multiple external CDNs | No runtime dependencies |
| Architecture | Multiple services | One Worker + D1 |

*Values are based on the project's development measurements.*

## 🧩 Architecture

```text
zeus-lite/
├── src/
│   └── index.js
├── schema.sql
├── wrangler.toml
├── package.json
├── package-lock.json
├── test/
│   └── smoke.mjs
├── deployer/
│   ├── src/
│   │   └── index.js
│   ├── build.mjs
│   ├── dist/
│   │   └── deployer.js
│   └── wrangler.toml
├── preview-dashboard.png
├── preview-login.png
├── preview-mobile.png
└── README.md
```

## 🚀 Installation

There are three deployment methods.

### Method 1: Automated deployment wizard (recommended)

The `deployer/` directory contains a standalone Cloudflare Worker that deploys ZEUS Lite automatically.

It handles:

1. Cloudflare API token validation.
2. Account selection.
3. Workers subdomain verification.
4. D1 database creation.
5. Worker deployment and D1 binding.
6. Final deployment URL generation.

#### Run locally

Requirements:
- Node.js
- npm

```bash
npm install
npm run deployer:dev
```

Open:

```text
http://127.0.0.1:8798
```

Your Cloudflare API token is sent to the local deployment wizard and is not stored by the application.

#### Deploy the wizard to Cloudflare

```bash
npm run deployer:deploy
```

Alternatively, create a new Worker and paste the contents of:

```text
deployer/dist/deployer.js
```

The wizard can then be accessed through its Cloudflare Worker URL.

**Required Cloudflare API Token permissions**

| Permission | Access |
|---|---|
| Workers Scripts | Edit |
| D1 | Edit |
| Account Settings | Read |

If account discovery is unavailable, the wizard provides an option to enter the Account ID manually.

### Method 2: Manual deployment using Wrangler

Install dependencies:

```bash
npm install
```

Authenticate with Cloudflare:

```bash
npx wrangler login
```

Create a D1 database:

```bash
npx wrangler d1 create zeus-lite
```

Copy the generated database ID into `wrangler.toml`:

```toml
[[d1_databases]]
binding = "DB"
database_name = "zeus-lite"
database_id = "YOUR_DATABASE_ID"
```

Deploy the Worker:

```bash
npx wrangler deploy
```

Open:

```text
https://zeus-lite.YOUR_SUBDOMAIN.workers.dev/panel
```

Set your initial panel password and start managing users.

### Method 3: Manual deployment through Cloudflare Dashboard

1. Create a new Cloudflare Worker.
2. Copy the contents of `src/index.js` into the Worker editor.
3. Create a D1 database named `zeus-lite`.
4. Open Worker Settings → Bindings.
5. Add a D1 binding:
   - Variable name: `DB`
   - Database: Your newly created D1 database.
6. Set Compatibility Date to `2026-01-01`.
7. Deploy the Worker.

The database tables are initialized automatically.

## ⚙️ Configuration

For Wrangler deployments, configure `wrangler.toml`:

```toml
[[d1_databases]]
binding = "DB"
database_name = "zeus-lite"
database_id = "YOUR_DATABASE_ID"
```

Replace `YOUR_DATABASE_ID` with the actual Cloudflare D1 database ID.

## 👤 Usage

| Endpoint | Description |
|---|---|
| `/panel` | Administration dashboard |
| `/sub/<username>` | User subscription |
| `/sub/<uuid>` | Subscription using UUID |
| `/ws` | VLESS WebSocket endpoint |

After creating a user:

1. Open the user management section.
2. Create or configure a user.
3. Generate the subscription link.
4. Import the link into a compatible client.

Supported clients include:

- v2rayNG
- Hiddify
- Streisand

TLS is automatically configured for commonly used TLS ports:

`443`, `2053`, `2083`, `2087`, `2096`, `8443`

Other ports use non-TLS configurations.

## 🧪 Development and Testing

Start the main Worker:

```bash
npm run dev
```

The local panel will be available at:

```text
http://127.0.0.1:8799
```

Run tests:

```bash
npm test
```

Build the deployment wizard:

```bash
npm run deployer:build
```

The project includes 18 smoke tests covering:

- Authentication
- User CRUD operations
- Subscription generation
- TCP forwarding
- Fragmented VLESS headers
- DNS resolution
- Traffic accounting

The deployment wizard also includes a Cloudflare API simulator with 16 test scenarios.

## 🔐 Password Recovery

If you forget the administration password, execute:

```bash
npx wrangler d1 execute zeus-lite --remote --command "DELETE FROM settings WHERE key='panel_password'"
```

Then reopen `/panel` and configure a new password.

## 🔄 Migration from Original ZEUS

ZEUS Lite uses the existing `users` and `settings` database tables.

To migrate:

1. Connect the Worker to your existing D1 database.
2. Configure the `DB` binding.
3. Deploy ZEUS Lite.

Existing users, UUIDs and traffic data are preserved.

Additional columns from the original ZEUS implementation are ignored when they are not required by ZEUS Lite.

## ⚠️ Limitations

- Device/IP connection limits are not implemented.
- Multiple devices can use the same UUID.
- Existing connections may remain active after a user plan changes.
- Traffic usage is written to D1 approximately every 60 seconds or when a connection closes.
- UDP support is limited to DNS on port 53.
- Other UDP traffic is blocked.
- Ports 22 and 25 are blocked.
- Private/internal destination addresses are blocked.
- Cloudflare Workers free plans have CPU and concurrent connection limitations.

## 🛡️ Security

- Passwords are hashed using SHA-256 with Salt.
- Authentication cookies use HttpOnly and SameSite=Lax.
- Cloudflare API tokens are not stored by the deployment wizard.
- Local deployment is recommended for personal use.
- Public deployment of the wizard allows anyone to use their own Cloudflare token to deploy a panel.

Do not expose your Cloudflare credentials or administrative passwords.

## 📜 License and Credits

ZEUS Lite is a rewritten, lightweight derivative of ZEUS PANEL.

The original project's code is distributed under a proprietary non-commercial license. According to the licensing terms described for this project, redistribution and public distribution of derivative versions are not permitted.

This project is intended for personal use and learning only. Commercial resale or unauthorized public redistribution is not permitted.

All original concepts and underlying logic remain the property of their respective authors.

**Project:** ZEUS Lite  
**Platform:** Cloudflare Workers + D1  
**Protocol:** VLESS over WebSocket

---

*Built as a lightweight alternative architecture for Cloudflare-based VPN panel management.*
