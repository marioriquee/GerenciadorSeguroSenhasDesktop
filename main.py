from pathlib import Path
import sys
import tkinter as tk
from tkinter import messagebox


if getattr(sys, "frozen", False):
    APP_DIR = Path(sys.executable).resolve().parent
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))
    CONFIG_DIR = APP_DIR.parent if APP_DIR.name.lower() == "output" else APP_DIR
else:
    APP_DIR = Path(__file__).resolve().parent
    BUNDLE_DIR = APP_DIR
    CONFIG_DIR = APP_DIR

SRC_DIR = BUNDLE_DIR / "src"
for import_dir in (BUNDLE_DIR, SRC_DIR):
    if str(import_dir) not in sys.path:
        sys.path.insert(0, str(import_dir))

from gerenciador_senhas_desktop.app import PasswordManagerApp
from gerenciador_senhas_desktop.core import PasswordManager


def main() -> int:
    root = tk.Tk()
    root.withdraw()

    try:
        manager = PasswordManager(root_dir=CONFIG_DIR)
    except Exception as exc:
        messagebox.showerror("Gerenciador de Senhas", str(exc))
        return 1

    root.deiconify()
    PasswordManagerApp(root, manager)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
