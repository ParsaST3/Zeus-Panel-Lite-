from pathlib import Path
import PyInstaller.__main__

root = Path(__file__).resolve().parents[1]
installer = Path(__file__).resolve().parent
worker = root / "src" / "index.js"
if not worker.exists():
    raise SystemExit("src/index.js not found")
PyInstaller.__main__.run([
    str(installer / "zeus_installer.py"),
    "--name=ZEUS-Installer",
    "--onefile",
    "--windowed",
    "--clean",
    "--noconfirm",
    "--add-data", f"{worker};.",
    "--collect-all", "requests",
])
