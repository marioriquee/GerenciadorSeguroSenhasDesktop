from __future__ import annotations

import os
import secrets
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk
from typing import Any, Callable

from .core import DomainError, PasswordManager


BG = "#f6f8fb"
SURFACE = "#ffffff"
SURFACE_SOFT = "#eaf7f4"
INK = "#172033"
MUTED = "#667085"
LINE = "#d8dee8"
ACCENT = "#0f766e"
ACCENT_STRONG = "#0b5f59"
ACCENT_DARK = "#0b3b38"
SIDEBAR = "#102a33"
SIDEBAR_SOFT = "#173844"
DANGER = "#b42318"
DANGER_SOFT = "#fff1f0"
SHADOW_LINE = "#edf1f6"


class ScrollableFrame(tk.Frame):
    def __init__(self, parent: tk.Widget, bg: str = BG):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self.window_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")

        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.inner.bind("<Configure>", self._update_scroll_region)
        self.canvas.bind("<Configure>", self._resize_inner)

        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")

    def _update_scroll_region(self, _event: tk.Event) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _resize_inner(self, event: tk.Event) -> None:
        self.canvas.itemconfigure(self.window_id, width=event.width)


class PasswordManagerApp:
    def __init__(self, root: tk.Tk, manager: PasswordManager):
        self.root = root
        self.manager = manager
        self.current_user: dict[str, Any] | None = None
        self.entries: list[dict[str, Any]] = []
        self.users: list[dict[str, Any]] = []
        self.audit: list[dict[str, Any]] = []
        self.visible_passwords: set[str] = set()
        self.current_tab = "vault"
        self.content_frame: tk.Frame | None = None
        self.toast_label: tk.Label | None = None
        self.toast_after: str | None = None
        self.entries_scroll: ScrollableFrame | None = None
        self.search_var = tk.StringVar()
        self.search_trace: str | None = None

        self.root.title(os.getenv("APP_TITLE") or "Gerenciador de Senhas Desenvolvimento UIS2")
        self.root.geometry("1180x780")
        self.root.minsize(980, 650)
        self.root.configure(bg=BG)
        self._configure_styles()
        self.show_initial()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(
            "TEntry",
            fieldbackground=SURFACE,
            foreground=INK,
            bordercolor=LINE,
            lightcolor=LINE,
            darkcolor=LINE,
            padding=4,
        )
        style.configure("TCombobox", fieldbackground=SURFACE, foreground=INK, bordercolor=LINE, padding=4)
        style.configure("Treeview", background=SURFACE, foreground=INK, fieldbackground=SURFACE, bordercolor=LINE, rowheight=34)
        style.configure("Treeview.Heading", background="#f8fafc", foreground=MUTED, font=("Segoe UI", 9, "bold"), padding=8)
        style.map("Treeview", background=[("selected", SURFACE_SOFT)], foreground=[("selected", INK)])

    def show_initial(self) -> None:
        if self.manager.has_users():
            self.show_login()
        else:
            self.show_setup()

    def _clear_root(self) -> None:
        if self.toast_after:
            self.root.after_cancel(self.toast_after)
            self.toast_after = None
        for child in self.root.winfo_children():
            child.destroy()
        self.toast_label = None
        self.content_frame = None
        self.entries_scroll = None

    def _make_button(self, parent: tk.Widget, text: str, command: Callable[[], None], kind: str = "secondary", compact: bool = False) -> tk.Button:
        colors = {
            "primary": (ACCENT, "white", ACCENT_STRONG),
            "secondary": (SURFACE, INK, "#eef2f6"),
            "danger": (DANGER_SOFT, DANGER, "#ffe4e0"),
            "ghost": (BG, MUTED, "#e8edf2"),
            "tab": (BG, MUTED, "#e8edf2"),
            "tab-active": (SURFACE_SOFT, INK, "#dcefeb"),
            "nav": (SIDEBAR, "#c6d2d7", SIDEBAR_SOFT),
            "nav-active": (ACCENT, "white", ACCENT_STRONG),
        }[kind]
        button = tk.Button(
            parent,
            text=text,
            command=command,
            bg=colors[0],
            fg=colors[1],
            activebackground=colors[2],
            activeforeground=colors[1],
            relief="flat",
            bd=0,
            padx=10 if compact else 14,
            pady=7 if compact else 9,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
            anchor="w" if kind.startswith("nav") else "center",
        )
        if kind == "secondary":
            button.configure(highlightbackground=LINE, highlightthickness=1)
        return button

    def _show_status(self, message: str) -> None:
        if not self.toast_label:
            return
        self.toast_label.configure(text=message)
        if self.toast_after:
            self.root.after_cancel(self.toast_after)
        self.toast_after = self.root.after(3200, lambda: self.toast_label and self.toast_label.configure(text=""))

    def _auth_shell(self, eyebrow: str, title: str) -> tuple[tk.Frame, tk.Label]:
        self._clear_root()
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True)
        outer.grid_rowconfigure(0, weight=1)
        outer.grid_columnconfigure(0, weight=1)

        card = tk.Frame(outer, bg=SURFACE, highlightbackground=LINE, highlightthickness=1)
        card.grid(row=0, column=0, padx=28, pady=28)

        rail = tk.Frame(card, bg=ACCENT_DARK, width=280, padx=28, pady=32)
        rail.grid(row=0, column=0, sticky="ns")
        rail.grid_propagate(False)
        tk.Label(rail, text="Desenvolvimento UIS2", bg=ACCENT_DARK, fg="#8fe3d8", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(
            rail,
            text="Cofre de\nSenhas",
            bg=ACCENT_DARK,
            fg="white",
            font=("Segoe UI", 24, "bold"),
            justify="left",
        ).pack(anchor="w", pady=(10, 0))

        rail_spacer = tk.Frame(rail, bg=ACCENT_DARK)
        rail_spacer.pack(fill="both", expand=True)
        tk.Label(
            rail,
            text="Gerenciador de Senhas do Desenvolvimento UIS2",
            bg=ACCENT_DARK,
            fg="#cce7e4",
            font=("Segoe UI", 9, "bold"),
            wraplength=210,
            justify="left",
        ).pack(anchor="w")

        panel = tk.Frame(card, bg=SURFACE, padx=38, pady=36)
        panel.grid(row=0, column=1, sticky="nsew")
        panel.grid_columnconfigure(0, weight=1, minsize=430)

        tk.Label(panel, text=eyebrow, bg=SURFACE, fg=ACCENT, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w")
        tk.Label(panel, text=title, bg=SURFACE, fg=INK, font=("Segoe UI", 22, "bold")).grid(row=1, column=0, sticky="w", pady=(6, 22))

        status = tk.Label(panel, text="", bg=SURFACE, fg=DANGER, font=("Segoe UI", 9), wraplength=360, justify="left")
        self.toast_label = status
        return panel, status

    def _form_entry(self, parent: tk.Widget, row: int, label: str, show: str | None = None) -> tk.StringVar:
        variable = tk.StringVar()
        tk.Label(parent, text=label, bg=SURFACE, fg=MUTED, font=("Segoe UI", 9, "bold")).grid(row=row, column=0, sticky="w", pady=(0, 5))
        entry = ttk.Entry(parent, textvariable=variable, show=show)
        entry.grid(row=row + 1, column=0, sticky="ew", pady=(0, 14), ipady=7)
        return variable

    def show_setup(self) -> None:
        panel, status = self._auth_shell("Primeiro acesso", "Gerenciador de Senhas do Desenvolvimento UIS2")
        name_var = self._form_entry(panel, 2, "Nome")
        username_var = self._form_entry(panel, 4, "Usuario")
        password_var = self._form_entry(panel, 6, "Senha", show="*")
        token_var = self._form_entry(panel, 8, "Codigo de instalacao", show="*")

        def submit() -> None:
            try:
                user = self.manager.setup_first_admin({
                    "name": name_var.get(),
                    "username": username_var.get().strip().lower(),
                    "password": password_var.get(),
                    "setupToken": token_var.get(),
                })
                self.enter_app(user)
            except DomainError as exc:
                status.configure(text=str(exc))

        self._make_button(panel, "Criar administrador", submit, "primary").grid(row=10, column=0, sticky="ew", pady=(3, 8))
        status.grid(row=11, column=0, sticky="ew")

    def show_login(self) -> None:
        panel, status = self._auth_shell("Acesso interno", "Gerenciador de Senhas do Desenvolvimento UIS2")
        username_var = self._form_entry(panel, 2, "Usuario")
        password_var = self._form_entry(panel, 4, "Senha", show="*")

        def submit() -> None:
            try:
                user = self.manager.login({
                    "username": username_var.get().strip().lower(),
                    "password": password_var.get(),
                })
                self.enter_app(user)
            except DomainError as exc:
                status.configure(text=str(exc))

        self.root.bind("<Return>", lambda _event: submit())
        self._make_button(panel, "Entrar", submit, "primary").grid(row=6, column=0, sticky="ew", pady=(5, 10))
        status.grid(row=7, column=0, sticky="ew")

    def enter_app(self, user: dict[str, Any]) -> None:
        self.current_user = user
        self.visible_passwords.clear()
        self.current_tab = "vault"
        self.show_app()

    def show_app(self) -> None:
        self._clear_root()
        self.root.unbind("<Return>")
        shell = tk.Frame(self.root, bg=BG)
        shell.pack(fill="both", expand=True)
        shell.grid_columnconfigure(1, weight=1)
        shell.grid_rowconfigure(0, weight=1)

        self._build_sidebar(shell)

        main = tk.Frame(shell, bg=BG, padx=26, pady=22)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)

        self._build_topbar(main)

        self.content_frame = tk.Frame(main, bg=BG)
        self.content_frame.grid(row=1, column=0, sticky="nsew")

        self.toast_label = tk.Label(main, text="", bg=BG, fg=INK, font=("Segoe UI", 9), anchor="w")
        self.toast_label.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        self.switch_tab("vault")

    def _build_topbar(self, parent: tk.Widget) -> None:
        topbar = tk.Frame(parent, bg=BG)
        topbar.grid(row=0, column=0, sticky="ew", pady=(0, 18))
        topbar.grid_columnconfigure(0, weight=1)

        title_box = tk.Frame(topbar, bg=BG)
        title_box.grid(row=0, column=0, sticky="w")
        self.page_eyebrow_label = tk.Label(title_box, text="Desenvolvimento UIS2", bg=BG, fg=ACCENT, font=("Segoe UI", 9, "bold"))
        self.page_eyebrow_label.pack(anchor="w")
        self.page_title_label = tk.Label(title_box, text="Cofre de Senhas", bg=BG, fg=INK, font=("Segoe UI", 22, "bold"))
        self.page_title_label.pack(anchor="w")

    def _build_sidebar(self, parent: tk.Widget) -> None:
        sidebar = tk.Frame(parent, bg=SIDEBAR, width=232, padx=16, pady=20)
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.grid_propagate(False)

        tk.Label(sidebar, text="Desenvolvimento UIS2", bg=SIDEBAR, fg="#8fe3d8", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(sidebar, text="Cofre", bg=SIDEBAR, fg="white", font=("Segoe UI", 21, "bold")).pack(anchor="w", pady=(3, 0))
        tk.Label(sidebar, text="de Senhas", bg=SIDEBAR, fg="#d7ece9", font=("Segoe UI", 13, "bold")).pack(anchor="w")

        self.tabs_frame = tk.Frame(sidebar, bg=SIDEBAR)
        self.tabs_frame.pack(fill="x", pady=(28, 0))

        spacer = tk.Frame(sidebar, bg=SIDEBAR)
        spacer.pack(fill="both", expand=True)

        user_box = tk.Frame(sidebar, bg=SIDEBAR_SOFT, padx=12, pady=12)
        user_box.pack(fill="x", pady=(0, 10))
        user_name = ""
        user_role = ""
        if self.current_user:
            role = "admin" if self.current_user["role"] == "admin" else "usuario"
            user_name = self.current_user["name"]
            user_role = role
        tk.Label(user_box, text=user_name, bg=SIDEBAR_SOFT, fg="white", font=("Segoe UI", 9, "bold"), wraplength=180, justify="left").pack(anchor="w")
        tk.Label(user_box, text=user_role, bg=SIDEBAR_SOFT, fg="#bfd0d5", font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(3, 0))
        self._make_button(sidebar, "Sair", self.logout, "nav").pack(fill="x")

    def _refresh_tabs(self) -> None:
        for child in self.tabs_frame.winfo_children():
            child.destroy()
        available = [("vault", "Senhas")]
        if self.current_user and self.current_user["role"] == "admin":
            available.extend([("users", "Usuarios"), ("audit", "Auditoria")])
        for tab_id, label in available:
            kind = "nav-active" if tab_id == self.current_tab else "nav"
            self._make_button(self.tabs_frame, label, lambda value=tab_id: self.switch_tab(value), kind).pack(fill="x", pady=4)

    def _update_page_title(self) -> None:
        if not hasattr(self, "page_title_label"):
            return
        titles = {
            "vault": ("Desenvolvimento UIS2", "Cofre de Senhas"),
            "users": ("Administracao", "Usuarios"),
            "audit": ("Administracao", "Auditoria"),
        }
        eyebrow, title = titles.get(self.current_tab, ("Desenvolvimento UIS2", "Cofre de Senhas"))
        self.page_eyebrow_label.configure(text=eyebrow)
        self.page_title_label.configure(text=title)

    def switch_tab(self, tab: str) -> None:
        if tab in {"users", "audit"} and (not self.current_user or self.current_user["role"] != "admin"):
            return
        self.current_tab = tab
        self._refresh_tabs()
        self._update_page_title()
        if not self.content_frame:
            return
        self.entries_scroll = None
        for child in self.content_frame.winfo_children():
            child.destroy()
        if tab == "vault":
            self._build_vault_view()
        elif tab == "users":
            self._build_users_view()
        elif tab == "audit":
            self._build_audit_view()

    def _build_vault_view(self) -> None:
        frame = self.content_frame
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(2, weight=1)

        toolbar = tk.Frame(frame, bg=SURFACE, padx=18, pady=16, highlightbackground=SHADOW_LINE, highlightthickness=1)
        toolbar.grid(row=0, column=0, sticky="ew")
        toolbar.grid_columnconfigure(0, weight=1)
        search_box = tk.Frame(toolbar, bg=SURFACE)
        search_box.grid(row=0, column=0, sticky="ew", padx=(0, 12))
        search_box.grid_columnconfigure(0, weight=1)
        tk.Label(search_box, text="Buscar", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w")
        ttk.Entry(search_box, textvariable=self.search_var).grid(row=1, column=0, sticky="ew", ipady=5)
        if self.search_trace is None:
            self.search_trace = self.search_var.trace_add("write", lambda *_: self.render_entries())
        self._make_button(toolbar, "Nova senha", self.open_entry_dialog, "primary").grid(row=0, column=1, sticky="sew", pady=(18, 0))

        metrics = tk.Frame(frame, bg=BG)
        metrics.grid(row=1, column=0, sticky="w", pady=16)
        self.entry_count_label = self._metric(metrics, "0", "senhas")
        self.category_count_label = self._metric(metrics, "0", "categorias")

        self.entries_scroll = ScrollableFrame(frame, bg=BG)
        self.entries_scroll.grid(row=2, column=0, sticky="nsew")
        self.entries_scroll.canvas.bind("<Configure>", lambda _event: self.render_entries(), add="+")
        self.load_vault()

    def _metric(self, parent: tk.Widget, value: str, label: str) -> tk.Label:
        box = tk.Frame(parent, bg=SURFACE, padx=18, pady=14, highlightbackground=SHADOW_LINE, highlightthickness=1)
        box.pack(side="left", padx=(0, 12))
        value_label = tk.Label(box, text=value, bg=SURFACE, fg=ACCENT_STRONG, font=("Segoe UI", 20, "bold"))
        value_label.pack(anchor="w")
        tk.Label(box, text=label, bg=SURFACE, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        return value_label

    def load_vault(self) -> None:
        if not self.current_user:
            return
        try:
            self.entries = self.manager.list_entries(self.current_user)
            self.render_entries()
            if self.manager.last_vault_errors:
                total = len(self.manager.last_vault_errors)
                names = ", ".join(self.manager.last_vault_errors[:3])
                suffix = "." if total <= 3 else "..."
                self._show_status(f"{total} registro(s) nao puderam ser descriptografados: {names}{suffix}")
        except DomainError as exc:
            self._show_status(str(exc))

    def _filtered_entries(self) -> list[dict[str, Any]]:
        query = self.search_var.get().strip().lower()
        if not query:
            return self.entries
        fields = ("title", "login", "url", "notes", "category")
        return [
            entry for entry in self.entries
            if any(query in str(entry.get(field) or "").lower() for field in fields)
        ]

    def render_entries(self) -> None:
        if not self.entries_scroll or not self.entries_scroll.winfo_exists():
            return
        for child in self.entries_scroll.inner.winfo_children():
            child.destroy()
        for column in range(4):
            self.entries_scroll.inner.grid_columnconfigure(column, weight=0)

        self.entry_count_label.configure(text=str(len(self.entries)))
        categories = {entry.get("category") for entry in self.entries if entry.get("category")}
        self.category_count_label.configure(text=str(len(categories)))

        entries = self._filtered_entries()
        if not entries:
            text = "Nenhuma senha cadastrada." if not self.entries else "Nenhum resultado encontrado."
            empty = tk.Label(
                self.entries_scroll.inner,
                text=text,
                bg=SURFACE,
                fg=MUTED,
                font=("Segoe UI", 11),
                pady=42,
                highlightbackground=SHADOW_LINE,
                highlightthickness=1,
            )
            empty.grid(row=0, column=0, sticky="ew", padx=2, pady=8)
            self.entries_scroll.inner.grid_columnconfigure(0, weight=1)
            return

        width = self.entries_scroll.canvas.winfo_width() or 900
        columns = max(1, min(3, width // 340))
        for column in range(columns):
            self.entries_scroll.inner.grid_columnconfigure(column, weight=1, uniform="entry")
        for index, entry in enumerate(entries):
            self._entry_card(self.entries_scroll.inner, entry).grid(row=index // columns, column=index % columns, sticky="nsew", padx=7, pady=7)

    def _entry_card(self, parent: tk.Widget, entry: dict[str, Any]) -> tk.Frame:
        card = tk.Frame(parent, bg=SURFACE, highlightbackground=SHADOW_LINE, highlightthickness=1)
        card.grid_columnconfigure(0, weight=1)

        stripe = tk.Frame(card, bg=ACCENT, height=3)
        stripe.grid(row=0, column=0, sticky="ew")

        body = tk.Frame(card, bg=SURFACE, padx=16, pady=15)
        body.grid(row=1, column=0, sticky="nsew")
        body.grid_columnconfigure(0, weight=1)

        header = tk.Frame(body, bg=SURFACE)
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(0, weight=1)
        tk.Label(header, text=entry["title"], bg=SURFACE, fg=INK, font=("Segoe UI", 12, "bold"), wraplength=250, justify="left").grid(row=0, column=0, sticky="w")
        if entry.get("category"):
            tk.Label(header, text=entry["category"], bg=SURFACE_SOFT, fg=ACCENT_STRONG, font=("Segoe UI", 8, "bold"), padx=8, pady=3).grid(row=0, column=1, sticky="e", padx=(8, 0))

        details = tk.Frame(body, bg=SURFACE)
        details.grid(row=1, column=0, sticky="ew", pady=(12, 12))
        visible = entry["id"] in self.visible_passwords
        password_text = entry["password"] if visible else "*" * 12
        rows = [
            ("Login", entry.get("login") or "-"),
            ("Senha", password_text),
            ("URL", entry.get("url") or "-"),
        ]
        if entry.get("notes"):
            rows.append(("Notas", entry.get("notes")))
        for row, (label, value) in enumerate(rows):
            tk.Label(details, text=label.upper(), bg=SURFACE, fg=MUTED, font=("Segoe UI", 8, "bold")).grid(row=row * 2, column=0, sticky="w")
            font = ("Consolas", 10) if label == "Senha" else ("Segoe UI", 10)
            tk.Label(details, text=value, bg=SURFACE, fg=INK, font=font, wraplength=290, justify="left").grid(row=row * 2 + 1, column=0, sticky="w", pady=(0, 8))

        actions = tk.Frame(body, bg=SURFACE)
        actions.grid(row=2, column=0, sticky="w")
        self._make_button(actions, "Ocultar" if visible else "Ver", lambda item=entry: self.toggle_password(item), "secondary", True).pack(side="left", padx=(0, 6), pady=3)
        self._make_button(actions, "Copiar", lambda item=entry: self.copy_password(item), "secondary", True).pack(side="left", padx=(0, 6), pady=3)
        self._make_button(actions, "Editar", lambda item=entry: self.open_entry_dialog(item), "secondary", True).pack(side="left", padx=(0, 6), pady=3)
        self._make_button(actions, "Excluir", lambda item=entry: self.delete_entry(item), "danger", True).pack(side="left", pady=3)
        return card

    def toggle_password(self, entry: dict[str, Any]) -> None:
        if entry["id"] in self.visible_passwords:
            self.visible_passwords.remove(entry["id"])
        else:
            self.visible_passwords.add(entry["id"])
        self.render_entries()

    def copy_password(self, entry: dict[str, Any]) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(entry["password"])
        self._show_status("Senha copiada.")

    def open_entry_dialog(self, entry: dict[str, Any] | None = None) -> None:
        if not self.current_user:
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Editar senha" if entry else "Nova senha")
        dialog.configure(bg=BG)
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        panel = tk.Frame(dialog, bg=SURFACE, padx=22, pady=22, highlightbackground=SHADOW_LINE, highlightthickness=1)
        panel.pack(fill="both", expand=True, padx=18, pady=18)
        panel.grid_columnconfigure(0, weight=1)
        tk.Label(panel, text="Editar senha" if entry else "Nova senha", bg=SURFACE, fg=INK, font=("Segoe UI", 17, "bold")).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 14))

        title_var = self._dialog_entry(panel, 1, "Titulo", entry.get("title") if entry else "")
        login_var = self._dialog_entry(panel, 3, "Login", entry.get("login") if entry else "")
        password_var = self._dialog_entry(panel, 5, "Senha", entry.get("password") if entry else "", show="*")
        password_entry = panel.grid_slaves(row=6, column=0)[0]
        url_var = self._dialog_entry(panel, 8, "URL", entry.get("url") if entry else "")
        category_var = self._dialog_entry(panel, 10, "Categoria", entry.get("category") if entry else "")

        button_row = tk.Frame(panel, bg=SURFACE)
        button_row.grid(row=7, column=0, sticky="w", pady=(0, 8))
        toggle_button = self._make_button(button_row, "Ver", lambda: self._toggle_dialog_password(password_entry, toggle_button), "secondary", True)
        toggle_button.pack(side="left", padx=(0, 8))
        self._make_button(button_row, "Gerar senha", lambda: password_var.set(self.generate_password()), "secondary", True).pack(side="left")

        tk.Label(panel, text="Notas", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9, "bold")).grid(row=12, column=0, sticky="w", pady=(0, 5))
        notes_text = tk.Text(panel, height=4, width=54, bg=SURFACE, fg=INK, bd=1, relief="solid", font=("Segoe UI", 10), wrap="word", highlightthickness=1, highlightbackground=LINE)
        notes_text.grid(row=13, column=0, sticky="ew", pady=(0, 12))
        if entry and entry.get("notes"):
            notes_text.insert("1.0", entry["notes"])

        actions = tk.Frame(panel, bg=SURFACE)
        actions.grid(row=14, column=0, sticky="e")

        def save() -> None:
            body = {
                "title": title_var.get(),
                "login": login_var.get(),
                "password": password_var.get(),
                "url": url_var.get(),
                "category": category_var.get(),
                "notes": notes_text.get("1.0", "end-1c"),
            }
            try:
                if entry:
                    self.manager.update_entry(entry["id"], body, self.current_user)
                    message = "Senha atualizada."
                else:
                    self.manager.create_entry(body, self.current_user)
                    message = "Senha cadastrada."
                dialog.destroy()
                self._show_status(message)
                self.load_vault()
            except DomainError as exc:
                messagebox.showerror("Gerenciador de Senhas", str(exc), parent=dialog)

        self._make_button(actions, "Cancelar", dialog.destroy, "secondary").pack(side="left", padx=(0, 8))
        self._make_button(actions, "Salvar", save, "primary").pack(side="left")

        title_widget = panel.grid_slaves(row=2, column=0)[0]
        title_widget.focus_set()
        self._center_window(dialog)

    def _dialog_entry(self, parent: tk.Widget, row: int, label: str, value: str = "", show: str | None = None) -> tk.StringVar:
        variable = tk.StringVar(value=value or "")
        tk.Label(parent, text=label, bg=SURFACE, fg=MUTED, font=("Segoe UI", 9, "bold")).grid(row=row, column=0, sticky="w", pady=(0, 5))
        entry = ttk.Entry(parent, textvariable=variable, show=show)
        entry.grid(row=row + 1, column=0, sticky="ew", pady=(0, 12), ipady=7)
        return variable

    def _center_window(self, window: tk.Toplevel) -> None:
        window.update_idletasks()
        root_x = self.root.winfo_rootx()
        root_y = self.root.winfo_rooty()
        root_width = self.root.winfo_width()
        root_height = self.root.winfo_height()
        width = window.winfo_width()
        height = window.winfo_height()
        x = root_x + max(0, (root_width - width) // 2)
        y = root_y + max(0, (root_height - height) // 2)
        window.geometry(f"+{x}+{y}")

    @staticmethod
    def _toggle_dialog_password(entry: ttk.Entry, button: tk.Button) -> None:
        visible = entry.cget("show") == ""
        entry.configure(show="*" if visible else "")
        button.configure(text="Ver" if visible else "Ocultar")

    @staticmethod
    def generate_password() -> str:
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*_-+="
        return "".join(secrets.choice(alphabet) for _ in range(24))

    def delete_entry(self, entry: dict[str, Any]) -> None:
        if not self.current_user:
            return
        if not messagebox.askyesno("Excluir senha", f"Excluir a senha \"{entry['title']}\"?"):
            return
        try:
            self.manager.delete_entry(entry["id"], self.current_user)
            self.visible_passwords.discard(entry["id"])
            self._show_status("Senha excluida.")
            self.load_vault()
        except DomainError as exc:
            self._show_status(str(exc))

    def _build_users_view(self) -> None:
        frame = self.content_frame
        frame.grid_columnconfigure(1, weight=1)
        frame.grid_rowconfigure(0, weight=1)

        form = tk.Frame(frame, bg=SURFACE, padx=20, pady=20, highlightbackground=SHADOW_LINE, highlightthickness=1)
        form.grid(row=0, column=0, sticky="new", padx=(0, 16))
        form.grid_columnconfigure(0, weight=1)
        tk.Label(form, text="Novo usuario", bg=SURFACE, fg=INK, font=("Segoe UI", 15, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 12))
        name_var = self._dialog_entry(form, 1, "Nome")
        username_var = self._dialog_entry(form, 3, "Usuario")
        password_var = self._dialog_entry(form, 5, "Senha", show="*")
        tk.Label(form, text="Perfil", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9, "bold")).grid(row=7, column=0, sticky="w", pady=(0, 5))
        role_var = tk.StringVar(value="user")
        role_select = ttk.Combobox(form, textvariable=role_var, values=("user", "admin"), state="readonly")
        role_select.grid(row=8, column=0, sticky="ew", pady=(0, 12), ipady=5)

        def create() -> None:
            if not self.current_user:
                return
            try:
                self.manager.create_user({
                    "name": name_var.get(),
                    "username": username_var.get().strip().lower(),
                    "password": password_var.get(),
                    "role": role_var.get(),
                }, self.current_user)
                name_var.set("")
                username_var.set("")
                password_var.set("")
                role_var.set("user")
                self._show_status("Usuario criado.")
                self.refresh_users()
            except DomainError as exc:
                self._show_status(str(exc))

        self._make_button(form, "Criar usuario", create, "primary").grid(row=9, column=0, sticky="ew")

        table_panel = tk.Frame(frame, bg=SURFACE, padx=20, pady=20, highlightbackground=SHADOW_LINE, highlightthickness=1)
        table_panel.grid(row=0, column=1, sticky="nsew")
        table_panel.grid_rowconfigure(1, weight=1)
        table_panel.grid_columnconfigure(0, weight=1)
        tk.Label(table_panel, text="Usuarios", bg=SURFACE, fg=INK, font=("Segoe UI", 15, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 12))
        self.users_tree = ttk.Treeview(table_panel, columns=("name", "username", "role", "status"), show="headings")
        for column, title, width in (
            ("name", "Nome", 180),
            ("username", "Usuario", 140),
            ("role", "Perfil", 120),
            ("status", "Status", 110),
        ):
            self.users_tree.heading(column, text=title)
            self.users_tree.column(column, width=width, anchor="w")
        self.users_tree.grid(row=1, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(table_panel, orient="vertical", command=self.users_tree.yview)
        scrollbar.grid(row=1, column=1, sticky="ns")
        self.users_tree.configure(yscrollcommand=scrollbar.set)
        self._make_button(table_panel, "Desativar selecionado", self.disable_selected_user, "danger").grid(row=2, column=0, sticky="e", pady=(12, 0))
        self.refresh_users()

    def refresh_users(self) -> None:
        if not self.current_user:
            return
        try:
            self.users = self.manager.list_users(self.current_user)
        except DomainError as exc:
            self._show_status(str(exc))
            return
        for item in self.users_tree.get_children():
            self.users_tree.delete(item)
        for user in self.users:
            role = "Administrador" if user["role"] == "admin" else "Usuario"
            status = "Ativo" if user["active"] else "Desativado"
            self.users_tree.insert("", "end", iid=user["id"], values=(user["name"], user["username"], role, status))

    def disable_selected_user(self) -> None:
        if not self.current_user:
            return
        selected = self.users_tree.selection()
        if not selected:
            self._show_status("Selecione um usuario.")
            return
        user_id = selected[0]
        target = next((item for item in self.users if item["id"] == user_id), None)
        if not target:
            return
        if not messagebox.askyesno("Desativar usuario", f"Desativar o usuario \"{target['username']}\"?"):
            return
        try:
            self.manager.disable_user(user_id, self.current_user)
            self._show_status("Usuario desativado.")
            self.refresh_users()
        except DomainError as exc:
            self._show_status(str(exc))

    def _build_audit_view(self) -> None:
        frame = self.content_frame
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        table_panel = tk.Frame(frame, bg=SURFACE, padx=20, pady=20, highlightbackground=SHADOW_LINE, highlightthickness=1)
        table_panel.grid(row=0, column=0, sticky="nsew")
        table_panel.grid_rowconfigure(1, weight=1)
        table_panel.grid_columnconfigure(0, weight=1)
        tk.Label(table_panel, text="Auditoria", bg=SURFACE, fg=INK, font=("Segoe UI", 15, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 12))
        self.audit_tree = ttk.Treeview(table_panel, columns=("date", "username", "action", "summary"), show="headings")
        for column, title, width in (
            ("date", "Data", 150),
            ("username", "Usuario", 120),
            ("action", "Acao", 130),
            ("summary", "Resumo", 420),
        ):
            self.audit_tree.heading(column, text=title)
            self.audit_tree.column(column, width=width, anchor="w")
        self.audit_tree.grid(row=1, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(table_panel, orient="vertical", command=self.audit_tree.yview)
        scrollbar.grid(row=1, column=1, sticky="ns")
        self.audit_tree.configure(yscrollcommand=scrollbar.set)
        self.refresh_audit()

    def refresh_audit(self) -> None:
        if not self.current_user:
            return
        try:
            self.audit = self.manager.list_audit(self.current_user)
        except DomainError as exc:
            self._show_status(str(exc))
            return
        for item in self.audit_tree.get_children():
            self.audit_tree.delete(item)
        for item in self.audit:
            self.audit_tree.insert("", "end", values=(
                self._format_date(item.get("at")),
                item.get("username") or "",
                item.get("action") or "",
                item.get("summary") or "",
            ))

    @staticmethod
    def _format_date(value: str | None) -> str:
        if not value:
            return ""
        try:
            current = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone()
            return current.strftime("%d/%m/%Y %H:%M")
        except ValueError:
            return value

    def logout(self) -> None:
        self.manager.logout(self.current_user)
        self.current_user = None
        self.entries = []
        self.users = []
        self.audit = []
        self.visible_passwords.clear()
        self.search_var.set("")
        self.show_login()
