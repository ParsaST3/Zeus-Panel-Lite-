/**
 * ساخت Deployer:
 *  ۱) سورس ZEUS Lite را به یک ماژول رشته‌ای تبدیل می‌کند (src/lite-source.js)
 *  ۲) یک نسخه‌ی تک‌فایلی آماده برای paste در داشبورد می‌سازد (dist/deployer.js)
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

const source = fs.readFileSync(path.join(root, "src/index.js"), "utf8");
const version = (source.match(/const VERSION = "([^"]+)"/) || [])[1] || "0.0.0";

fs.mkdirSync(path.join(here, "src"), { recursive: true });
fs.writeFileSync(
  path.join(here, "src/lite-source.js"),
  "// این فایل به‌صورت خودکار توسط build.mjs ساخته می‌شود؛ دستی ویرایش نکنید.\n" +
    `export const LITE_VERSION = ${JSON.stringify(version)};\n` +
    `export const LITE_SOURCE = ${JSON.stringify(source)};\n`,
);

await build({
  entryPoints: [path.join(here, "src/index.js")],
  bundle: true,
  format: "esm",
  target: "es2022",
  outfile: path.join(here, "dist/deployer.js"),
  legalComments: "none",
  charset: "utf8",
});

const stat = fs.statSync(path.join(here, "dist/deployer.js"));
console.log(`ZEUS Lite Deployer ساخته شد — نسخه پنل: ${version} — ${(stat.size / 1024).toFixed(1)} KB`);
