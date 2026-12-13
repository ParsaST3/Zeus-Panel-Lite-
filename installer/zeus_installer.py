import json
import os
import re
import sys
import threading
import webbrowser
import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path

import requests

API = "https://api.cloudflare.com/client/v4"
TIMEOUT = 45

def resource_path(name):
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / name

def api_call(token, path, method="GET", **kwargs):
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.request(method, API + path, headers=headers, timeout=TIMEOUT, **kwargs)
    try:
        data = response.json()
    except Exception:
        raise RuntimeError(f"پاسخ نامعتبر Cloudflare (HTTP {response.status_code})")
    if not response.ok or data.get("success") is False:
        errors = data.get("errors") or []
        detail = " | ".join(x.get("message", "") for x in errors) or f"HTTP {response.status_code}"
        raise RuntimeError(detail)
    return data.get("result")

class ZeusInstaller:
    def __init__(self, root):
        self.root = root
        root.title("ZEUS Lite | نصب‌کننده ویندوز")
        root.geometry("650x630")
        root.minsize(600, 540)
        root.configure(bg="#0b1018")
        self.token = tk.StringVar(master=root)
        self.account = tk.StringVar()
        self.worker = tk.StringVar(value="zeus-lite")
        self.status = tk.StringVar(value="توکن Cloudflare را وارد کنید.")
        self.accounts = []
        self.busy = False
        self.build_ui()

    def build_ui(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TCombobox", fieldbackground="#111b29", background="#1a2636",
                        foreground="#eaf0f8", arrowcolor="#f5b301")
        style.configure("TProgressbar", troughcolor="#172131", background="#f5b301")
        tk.Label(self.root, text="ZEUS LITE", bg="#0b1018", fg="#f5b301",
                 font=("Segoe UI", 22, "bold")).pack(pady=(20, 2))
        tk.Label(self.root, text="نصب خودکار روی Cloudflare Workers + D1",
                 bg="#0b1018", fg="#9aa9bd", font=("Segoe UI", 10)).pack(pady=(0, 18))
        card = tk.Frame(self.root, bg="#111a26", highlightbackground="#263548",
                        highlightthickness=1, padx=18, pady=16)
        card.pack(fill="x", padx=22)
        self.label(card, "Cloudflare API Token")
        tokenrow = tk.Frame(card, bg="#111a26")
        tokenrow.pack(fill="x", pady=(5, 12))
        self.token_entry = tk.Entry(tokenrow, textvariable=self.token, show="",
                                    bg="#0a111b", fg="#eaf0f8", insertbackground="white",
                                    relief="flat", font=("Consolas", 10), exportselection=False)
        self.token_entry.pack(side="left", fill="x", expand=True, ipady=10, padx=(0, 8))
        self.token_entry.bind("<Control-v>", self.paste_token)
        self.token_entry.bind("<Control-V>", self.paste_token)
        self.token_entry.bind("<Shift-Insert>", self.paste_token)
        self.token_menu = tk.Menu(self.root, tearoff=0)
        self.token_menu.add_command(label="Paste", command=self.paste_token)
        self.token_menu.add_command(label="Select all", command=lambda: self.token_entry.select_range(0, "end"))
        self.token_entry.bind("<Button-3>", self.show_token_menu)
        self.token_toggle = tk.Button(tokenrow, text="مخفی", command=self.toggle_token, bg="#263548",
                  fg="white", relief="flat", padx=12)
        self.token_toggle.pack(side="right")
        tk.Button(card, text="ساخت توکن با دسترسی‌های آماده",
                  command=self.open_token_page, bg="#263548", fg="#f5b301",
                  activebackground="#344963", relief="flat",
                  font=("Segoe UI", 9, "bold"), pady=8).pack(fill="x", pady=(0, 10))
        tk.Button(card, text="بررسی توکن و دریافت اکانت‌ها", command=self.verify,
                  bg="#263548", fg="white", activebackground="#344963",
                  relief="flat", font=("Segoe UI", 10, "bold"), pady=9).pack(fill="x")
        self.label(card, "اکانت Cloudflare")
        self.account_box = ttk.Combobox(card, textvariable=self.account, state="readonly")
        self.account_box.pack(fill="x", ipady=5, pady=(5, 12))
        self.label(card, "نام Worker (فقط حروف انگلیسی، عدد و خط تیره)")
        tk.Entry(card, textvariable=self.worker, bg="#0a111b", fg="#eaf0f8",
                 insertbackground="white", relief="flat", font=("Consolas", 11)
                 ).pack(fill="x", ipady=9, pady=(5, 14))
        self.install_btn = tk.Button(card, text="ساخت دیتابیس و نصب ZEUS Lite",
                  command=self.install, bg="#f5b301", fg="#17120a",
                  activebackground="#ffd04a", relief="flat",
                  font=("Segoe UI", 11, "bold"), pady=11)
        self.install_btn.pack(fill="x")
        self.progress = ttk.Progressbar(self.root, mode="indeterminate")
        self.progress.pack(fill="x", padx=22, pady=(16, 8))
        tk.Label(self.root, textvariable=self.status, bg="#0b1018", fg="#dce5f1",
                 font=("Segoe UI", 9), wraplength=590, justify="right").pack(fill="x", padx=25)
        self.log = tk.Text(self.root, height=9, bg="#070c12", fg="#a9bacd",
                           insertbackground="white", relief="flat", font=("Consolas", 9),
                           padx=10, pady=8, state="disabled")
        self.log.pack(fill="both", expand=True, padx=22, pady=(12, 18))
        tk.Label(self.root, text="توکن فقط در حافظه برنامه نگهداری می‌شود و ذخیره نمی‌شود.",
                 bg="#0b1018", fg="#6f8096", font=("Segoe UI", 8)).pack(side="bottom", pady=(0, 10))

    def label(self, parent, text):
        tk.Label(parent, text=text, bg="#111a26", fg="#c3cfdd",
                 font=("Segoe UI", 9, "bold"), anchor="e").pack(fill="x", pady=(7, 0))

    def open_token_page(self):
        webbrowser.open("https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_scripts%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22d1%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22memberships%22%2C%22type%22%3A%22read%22%7D%5D&accountId=%2A&zoneId=all&name=ZEUS%20Lite%20Installer")
        self.set_status("فرم ساخت توکن ZEUS با دسترسی‌های لازم باز شد؛ فقط Create Token را بزنید و توکن را کپی کنید.")

    def toggle_token(self):
        hidden = self.token_entry.cget("show") == ""
        self.token_entry.configure(show="•" if hidden else "")
        self.token_toggle.configure(text="نمایش" if hidden else "مخفی")

    def paste_token(self, event=None):
        try:
            value = self.root.clipboard_get()
            self.token_entry.focus_set()
            try:
                self.token_entry.delete("sel.first", "sel.last")
            except tk.TclError:
                pass
            self.token_entry.insert("insert", value.strip())
            self.token.set(self.token_entry.get())
        except tk.TclError:
            self.set_status("Clipboard خالی است یا متن قابل Paste نیست.")
        return "break"

    def show_token_menu(self, event):
        self.token_entry.focus_set()
        self.token_menu.tk_popup(event.x_root, event.y_root)

    def logline(self, text):
        def add():
            self.log.configure(state="normal")
            self.log.insert("end", text + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")
        self.root.after(0, add)

    def set_status(self, text):
        self.root.after(0, lambda: self.status.set(text))

    def run_job(self, fn):
        if self.busy:
            return
        self.busy = True
        self.progress.start(12)
        self.install_btn.configure(state="disabled")
        def runner():
            try:
                fn()
            except Exception as exc:
                self.logline("خطا: " + str(exc))
                self.set_status("عملیات ناموفق بود. جزئیات در گزارش پایین آمده است.")
                self.root.after(0, lambda: messagebox.showerror("خطا", str(exc)))
            finally:
                self.busy = False
                self.root.after(0, self.progress.stop)
                self.root.after(0, lambda: self.install_btn.configure(state="normal"))
        threading.Thread(target=runner, daemon=True).start()

    def verify(self):
        token = self.token.get().strip()
        if len(token) < 20:
            messagebox.showwarning("توکن", "ابتدا API Token را وارد کنید.")
            return
        def job():
            self.logline("در حال بررسی توکن...")
            api_call(token, "/user/tokens/verify")
            accounts = api_call(token, "/accounts?per_page=50") or []
            if not accounts:
                raise RuntimeError("هیچ اکانتی برای این توکن پیدا نشد.")
            self.accounts = accounts
            values = [f'{a.get("name", "Account")}  |  {a["id"]}' for a in accounts]
            def update():
                self.account_box["values"] = values
                self.account_box.current(0)
            self.root.after(0, update)
            self.logline(f"{len(accounts)} اکانت پیدا شد؛ توکن معتبر است.")
            self.set_status("توکن معتبر است. اکانت را انتخاب و نصب را شروع کنید.")
        self.run_job(job)

    def install(self):
        token = self.token.get().strip()
        index = self.account_box.current()
        name = self.worker.get().strip().lower()
        if len(token) < 20 or index < 0:
            messagebox.showwarning("اطلاعات ناقص", "ابتدا توکن را بررسی و اکانت را انتخاب کنید.")
            return
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,51}[a-z0-9])?", name) or len(name) < 2:
            messagebox.showwarning("نام Worker", "نام باید ۲ تا ۵۳ کاراکتر و شامل a-z، عدد یا خط تیره باشد.")
            return
        account = self.accounts[index]["id"]
        def job():
            worker_source = resource_path("index.js").read_text(encoding="utf-8")
            self.logline("۱/۵ دریافت یا ساخت ساب‌دامین workers.dev...")
            try:
                sub = api_call(token, f"/accounts/{account}/workers/subdomain")
                subdomain = (sub or {}).get("subdomain")
            except Exception:
                subdomain = None
            if not subdomain:
                import secrets, string
                suffix = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(7))
                made = api_call(token, f"/accounts/{account}/workers/subdomain", "PUT",
                                json={"subdomain": "zeus-" + suffix})
                subdomain = made["subdomain"]
            db_name = name[:26] + "-db"
            self.logline("۲/۵ ساخت دیتابیس D1...")
            try:
                db = api_call(token, f"/accounts/{account}/d1/database", "POST",
                              json={"name": db_name})
            except Exception as create_error:
                listing = api_call(token, f"/accounts/{account}/d1/database?per_page=100") or []
                existing = next((x for x in listing if x.get("name") == db_name), None)
                if not existing:
                    raise create_error
                db = existing
            db_id = db.get("uuid") or db.get("id")
            if not db_id:
                raise RuntimeError("Cloudflare شناسه دیتابیس را برنگرداند.")
            self.logline("۳/۵ آپلود Worker و اتصال D1...")
            metadata = {"main_module": "index.js", "compatibility_date": "2026-01-01",
                        "bindings": [{"type": "d1", "name": "DB", "id": db_id}]}
            files = {
                "metadata": ("metadata.json", json.dumps(metadata), "application/json"),
                "index.js": ("index.js", worker_source, "application/javascript+module")
            }
            api_call(token, f"/accounts/{account}/workers/scripts/{name}", "PUT", files=files)
            self.logline("۴/۵ فعال‌سازی آدرس workers.dev...")
            api_call(token, f"/accounts/{account}/workers/scripts/{name}/subdomain", "POST",
                     json={"enabled": True, "previews_enabled": False})
            panel_url = f"https://{name}.{subdomain}.workers.dev/panel"
            self.logline("۵/۵ نصب تمام شد.")
            self.set_status("نصب موفق بود: " + panel_url)
            self.root.after(0, lambda: messagebox.showinfo(
                "نصب موفق", f"پنل ساخته شد:\n{panel_url}\n\nدیتابیس: {db_name}\n\nپس از باز کردن پنل، رمز مدیریت را تعیین کنید."))
        self.run_job(job)

if __name__ == "__main__":
    root = tk.Tk()
    app = ZeusInstaller(root)
    root.mainloop()
