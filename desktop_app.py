"""
WinTask Inspector — Pure Native Windows Desktop Software.
Mirrors the clean Web UI layout (topbar, 4 summary cards, category tabs,
process table, and right-hand inspector panel) using 100% native Tkinter/ttk
with zero browser or local web server.
"""

import ctypes
import os
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk
import urllib.parse
import webbrowser
from typing import Any, Dict, List, Optional

import process_inspector as pi
import threat_detector as td
import updater

if pi.IS_WINDOWS:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

APP_TITLE = "WinTask Inspector"
APP_VERSION = "1.0.1"
SYS_CARD_TITLE = "Windows System" if pi.IS_WINDOWS else "Linux System"
SYS_TAB_TITLE = "Windows Provided" if pi.IS_WINDOWS else "System Provided"
SYS_ROW_LABEL = "Windows OS" if pi.IS_WINDOWS else "System OS"
TRASH_LABEL = "Recycle Bin" if pi.IS_WINDOWS else "Trash"

# Exact Web UI Dark Palette
BG = "#0d1117"
SURFACE = "#161b22"
SURFACE_2 = "#1f2630"
BORDER = "#30363d"
TEXT = "#e6edf3"
MUTED = "#8b949e"
ACCENT = "#388bfd"
WIN_BLUE = "#79c0ff"
THIRD_GREEN = "#56d364"
SUSP_RED = "#f85149"
SUSP_TEXT = "#ff7b72"
WARN_AMBER = "#d29922"
WARN_TEXT = "#f0b72f"


def resource_path(rel: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel)


def build_search_url(engine: str, name: str, sha256: str = "") -> str:
    engine = (engine or "google").lower()
    if engine == "virustotal_ip":
        return f"https://www.virustotal.com/gui/ip-address/{urllib.parse.quote_plus(name)}"
    if engine == "virustotal":
        if sha256:
            return f"https://www.virustotal.com/gui/file/{sha256}"
        return f"https://www.virustotal.com/gui/search/{urllib.parse.quote_plus(name)}"
    q = urllib.parse.quote_plus(f'"{name}" process windows safe OR malware')
    return f"https://www.google.com/search?q={q}"


class WinTaskDesktopApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_TITLE} — Process & Running File Manager")
        self.geometry("1360x840")
        self.minsize(1100, 680)
        self.configure(bg=BG)

        if pi.IS_WINDOWS:
            ico_path = resource_path(os.path.join("assets", "app.ico"))
            if os.path.isfile(ico_path):
                try:
                    self.iconbitmap(ico_path)
                except Exception:
                    pass

        self.processes: List[Dict[str, Any]] = []
        self.filtered: List[Dict[str, Any]] = []
        self.selected_proc: Optional[Dict[str, Any]] = None
        self.selected_details: Optional[Dict[str, Any]] = None
        self.current_filter = "all"
        self.auto_refresh_job: Optional[str] = None
        self.is_loading = False
        self.inspector_visible = False
        self.pending_update: Optional[Dict[str, Any]] = None

        self.search_var = tk.StringVar()
        self.sort_var = tk.StringVar(value="Sort: Risk & Memory")
        self.auto_refresh_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready")

        self._setup_styles()
        self._build_ui()
        self.refresh_processes(deep=False)

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background=SURFACE,
            foreground=TEXT,
            fieldbackground=SURFACE,
            borderwidth=0,
            rowheight=29,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background=SURFACE_2,
            foreground=MUTED,
            relief="flat",
            padding=(8, 7),
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Treeview",
            background=[("selected", "#1c4a8a")],
            foreground=[("selected", "#ffffff")],
        )
        style.map("Treeview.Heading", background=[("active", BORDER)])

    def _btn(
        self,
        parent: tk.Widget,
        text: str,
        cmd: Any,
        bg: str = SURFACE_2,
        fg: str = TEXT,
        border: bool = True,
        padx: int = 11,
        pady: int = 5,
    ) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            command=cmd,
            bg=bg,
            fg=fg,
            activebackground=BORDER,
            activeforeground=fg,
            relief="flat",
            bd=0,
            highlightbackground=BORDER,
            highlightthickness=1 if border else 0,
            padx=padx,
            pady=pady,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        )

    def _build_ui(self) -> None:
        shell = tk.Frame(self, bg=BG, padx=18, pady=14)
        shell.pack(fill="both", expand=True)

        # ================= TOPBAR =================
        topbar = tk.Frame(shell, bg=BG)
        topbar.pack(fill="x", pady=(0, 12))

        brand = tk.Frame(topbar, bg=BG)
        brand.pack(side="left")
        icon_lbl = tk.Label(
            brand, text="WT", bg="#2473eb", fg="#ffffff", font=("Segoe UI", 12, "bold"), width=3, height=1, pady=5
        )
        icon_lbl.pack(side="left", padx=(0, 12))
        title_col = tk.Frame(brand, bg=BG)
        title_col.pack(side="left")
        tk.Label(title_col, text="WinTask Inspector", font=("Segoe UI", 14, "bold"), bg=BG, fg=TEXT).pack(anchor="w")
        tk.Label(
            title_col,
            text="Separate Windows OS programs, inspect running files, stop/delete, and search the web",
            font=("Segoe UI", 9),
            bg=BG,
            fg=MUTED,
        ).pack(anchor="w")

        actions = tk.Frame(topbar, bg=BG)
        actions.pack(side="right")

        is_adm = pi.is_admin()
        tk.Label(
            actions,
            text="Admin Mode" if is_adm else "Standard User",
            bg=SURFACE_2,
            fg=THIRD_GREEN if is_adm else MUTED,
            padx=9,
            pady=4,
            font=("Segoe UI", 8, "bold"),
            highlightbackground=BORDER,
            highlightthickness=1,
        ).pack(side="left", padx=4)

        self._btn(actions, "Refresh", lambda: self.refresh_processes(False)).pack(side="left", padx=3)
        self.check_update_btn = self._btn(actions, "Check Update", lambda: self._action_check_update(silent=False))
        self.check_update_btn.pack(side="left", padx=3)
        self.install_update_btn = self._btn(
            actions, "Install Update", self._action_install_update, bg="#238636", fg="#ffffff", border=False
        )
        # Note: install_update_btn is intentionally NOT packed until an update is found!
        self.deep_btn = self._btn(
            actions, "Deep Threat Scan", lambda: self.refresh_processes(True), bg=ACCENT, fg="#ffffff", border=False
        )
        self.deep_btn.pack(side="left", padx=3)

        self.more_btn = self._btn(actions, "☰", self._open_more_menu, padx=10)
        self.more_btn.pack(side="left", padx=(4, 0))

        self.more_menu = tk.Menu(self, tearoff=0, bg=SURFACE_2, fg=TEXT, activebackground=ACCENT, activeforeground="#ffffff")
        self.more_menu.add_checkbutton(
            label="Auto-refresh (5s)",
            variable=self.auto_refresh_var,
            command=self._toggle_auto_refresh,
        )
        self.more_menu.add_separator()
        self.more_menu.add_command(
            label="Search All Suspicious (Google)",
            command=lambda: self._search_all_suspicious("google"),
        )
        self.more_menu.add_command(
            label="VirusTotal All Suspicious",
            command=lambda: self._search_all_suspicious("virustotal"),
        )
        if not is_adm:
            self.more_menu.add_separator()
            self.more_menu.add_command(label="Run as Admin", command=self._relaunch_admin)

        # ================= 4 SUMMARY CARDS =================
        cards_row = tk.Frame(shell, bg=BG)
        cards_row.pack(fill="x", pady=(0, 12))

        self.card_frames: Dict[str, tk.Frame] = {}
        self.card_values: Dict[str, tk.Label] = {}
        card_defs = [
            ("all", "All Running", TEXT),
            ("windows", SYS_CARD_TITLE, "#2f81f7"),
            ("third_party", "Third-Party Apps", "#3fb950"),
            ("suspicious", "Suspicious / Flagged", "#f85149"),
        ]
        for idx, (key, title, val_col) in enumerate(card_defs):
            card = tk.Frame(
                cards_row,
                bg=SURFACE,
                padx=14,
                pady=10,
                highlightbackground=ACCENT if key == "all" else BORDER,
                highlightthickness=2 if key == "all" else 1,
                cursor="hand2",
            )
            card.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 6, 0))
            lbl = tk.Label(card, text=title, font=("Segoe UI", 9), bg=SURFACE, fg=MUTED, cursor="hand2")
            lbl.pack(anchor="w")
            val = tk.Label(card, text="0", font=("Segoe UI", 18, "bold"), bg=SURFACE, fg=val_col, cursor="hand2")
            val.pack(anchor="w")
            self.card_frames[key] = card
            self.card_values[key] = val
            for w in (card, lbl, val):
                w.bind("<Button-1>", lambda _e, k=key: self._set_filter(k))

        # ================= TOOLBAR (TABS + SEARCH/SORT) =================
        toolbar = tk.Frame(shell, bg=BG)
        toolbar.pack(fill="x", pady=(0, 10))

        tabs_frame = tk.Frame(toolbar, bg=BG)
        tabs_frame.pack(side="left")
        self.tab_buttons: Dict[str, tk.Button] = {}
        tab_defs = [
            ("all", "All Processes"),
            ("windows", SYS_TAB_TITLE),
            ("third_party", "Third-Party"),
            ("suspicious", "Suspicious"),
        ]
        for key, label in tab_defs:
            btn = self._btn(
                tabs_frame,
                label,
                lambda k=key: self._set_filter(k),
                bg=ACCENT if key == "all" else SURFACE,
                fg="#ffffff" if key == "all" else MUTED,
                padx=12,
                pady=5,
            )
            btn.pack(side="left", padx=(0, 6))
            self.tab_buttons[key] = btn

        # Right side: Quick row action buttons + Search + Sort
        right_tb = tk.Frame(toolbar, bg=BG)
        right_tb.pack(side="right", fill="x", expand=True)

        sort_box = ttk.Combobox(
            right_tb,
            textvariable=self.sort_var,
            values=[
                "Sort: Risk & Memory",
                "Sort: Memory (High -> Low)",
                "Sort: Name (A -> Z)",
                "Sort: PID (Low -> High)",
            ],
            state="readonly",
            width=23,
        )
        sort_box.pack(side="right")
        sort_box.bind("<<ComboboxSelected>>", lambda *_: self._apply_filters())

        search_wrap = tk.Frame(right_tb, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        search_wrap.pack(side="right", fill="x", expand=True, padx=(24, 8))
        tk.Label(search_wrap, text="Search:", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9), padx=8).pack(side="left")
        search_entry = tk.Entry(
            search_wrap,
            textvariable=self.search_var,
            bg=SURFACE,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            font=("Segoe UI", 9),
        )
        search_entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
        self.search_var.trace_add("write", lambda *_: self._apply_filters())

        # Quick Action Strip (mirrors per-row Web / VT / Stop / Delete)
        qstrip = tk.Frame(shell, bg=BG)
        qstrip.pack(fill="x", pady=(0, 8))
        tk.Label(qstrip, text="Selected Row Actions:", bg=BG, fg=MUTED, font=("Segoe UI", 8, "bold")).pack(
            side="left", padx=(0, 8)
        )
        self._btn(qstrip, "Web (Google)", self._action_google_selected, padx=9, pady=3).pack(side="left", padx=3)
        self._btn(qstrip, "VT (VirusTotal)", self._action_vt_selected, bg="#2b2414", fg=WARN_TEXT, padx=9, pady=3).pack(
            side="left", padx=3
        )
        self._btn(qstrip, "Stop", self._action_stop_selected, bg="#2d1719", fg=SUSP_TEXT, padx=9, pady=3).pack(
            side="left", padx=3
        )
        self._btn(qstrip, "Delete", self._action_delete_selected, bg=SUSP_RED, fg="#ffffff", border=False, padx=9, pady=3).pack(
            side="left", padx=3
        )
        tk.Label(qstrip, textvariable=self.status_var, bg=BG, fg=MUTED, font=("Segoe UI", 8)).pack(side="right")

        # ================= WORKSPACE (TABLE + INSPECTOR) =================
        self.workspace = tk.PanedWindow(shell, orient="horizontal", bg=BG, sashwidth=8, sashrelief="flat")
        self.workspace.pack(fill="both", expand=True)

        # Table Container
        table_card = tk.Frame(self.workspace, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        self.workspace.add(table_card, stretch="always", minsize=640)

        cols = ("name", "pid", "category", "risk", "memory", "publisher", "path")
        self.tree = ttk.Treeview(table_card, columns=cols, show="headings", selectmode="browse")
        col_defs = [
            ("name", "Process", 180, "w"),
            ("pid", "PID", 65, "e"),
            ("category", "Category", 105, "w"),
            ("risk", "Risk", 120, "w"),
            ("memory", "Memory", 85, "e"),
            ("publisher", "Publisher", 150, "w"),
            ("path", "Executable Path", 280, "w"),
        ]
        for cid, title, width, anchor in col_defs:
            self.tree.heading(cid, text=title)
            self.tree.column(cid, width=width, anchor=anchor)

        self.tree.tag_configure("suspicious", foreground=SUSP_TEXT, background="#211417")
        self.tree.tag_configure("windows", foreground=WIN_BLUE)
        self.tree.tag_configure("third_party", foreground=TEXT)

        ysb = ttk.Scrollbar(table_card, orient="vertical", command=self.tree.yview)
        xsb = ttk.Scrollbar(table_card, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        table_card.grid_rowconfigure(0, weight=1)
        table_card.grid_columnconfigure(0, weight=1)

        self.tree.bind("<<TreeviewSelect>>", self._on_select_row)
        self.tree.bind("<Button-3>", self._on_right_click)

        # Right-click menu
        self.ctx_menu = tk.Menu(self, tearoff=0, bg=SURFACE_2, fg=TEXT)
        self.ctx_menu.add_command(label="Scan on VirusTotal (VT)", command=self._action_vt_selected)
        self.ctx_menu.add_command(label="Search on Google (Web)", command=self._action_google_selected)
        self.ctx_menu.add_command(label="Free Threat Intel Check (Hash)", command=self._action_threat_intel)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Stop Process", command=self._action_stop_selected)
        self.ctx_menu.add_command(label="Stop & Delete File", command=self._action_delete_selected)

        # Right Inspector Drawer (matching Web UI aside)
        self.inspector_card = tk.Frame(
            self.workspace, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, width=380
        )

        insp_hdr = tk.Frame(self.inspector_card, bg=SURFACE_2, padx=14, pady=12)
        insp_hdr.pack(fill="x")
        hdr_left = tk.Frame(insp_hdr, bg=SURFACE_2)
        hdr_left.pack(side="left", fill="x", expand=True)
        self.insp_name = tk.Label(
            hdr_left, text="Process Name", font=("Segoe UI", 12, "bold"), bg=SURFACE_2, fg=TEXT, anchor="w"
        )
        self.insp_name.pack(anchor="w")
        self.insp_cat_badge = tk.Label(
            hdr_left, text="Category", font=("Segoe UI", 8, "bold"), bg=SURFACE, fg=WIN_BLUE, padx=8, pady=2
        )
        self.insp_cat_badge.pack(anchor="w", pady=(4, 0))
        tk.Button(
            insp_hdr,
            text="✕",
            command=self._close_inspector,
            bg=SURFACE_2,
            fg=MUTED,
            relief="flat",
            bd=0,
            font=("Segoe UI", 11, "bold"),
            cursor="hand2",
        ).pack(side="right", anchor="n")

        # Scrollable Inspector Body
        canvas = tk.Canvas(self.inspector_card, bg=SURFACE, highlightthickness=0)
        insp_sb = ttk.Scrollbar(self.inspector_card, orient="vertical", command=canvas.yview)
        self.insp_body = tk.Frame(canvas, bg=SURFACE, padx=14, pady=12)
        self.insp_body.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas_win = canvas.create_window((0, 0), window=self.insp_body, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(canvas_win, width=e.width))
        canvas.configure(yscrollcommand=insp_sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        insp_sb.pack(side="right", fill="y")

        self.insp_rows: Dict[str, tk.Label] = {}
        detail_keys = [
            "Risk Score",
            "PID / Parent",
            "Memory / Threads",
            "Publisher",
            "Description",
            "File Size",
            "PE Max Entropy",
            "Digital Signature",
            "Signer",
        ]
        for dk in detail_keys:
            r = tk.Frame(self.insp_body, bg=SURFACE)
            r.pack(fill="x", pady=3)
            tk.Label(r, text=dk, font=("Segoe UI", 8), bg=SURFACE, fg=MUTED).pack(side="left")
            val = tk.Label(r, text="-", font=("Segoe UI", 8, "bold"), bg=SURFACE, fg=TEXT, wraplength=200, justify="right")
            val.pack(side="right")
            self.insp_rows[dk] = val
            tk.Frame(self.insp_body, bg="#222831", height=1).pack(fill="x", pady=(1, 2))

        self.intel_box = self._add_code_block("FREE THREAT INTEL (CIRCL + MALWAREBAZAAR)", height=4)
        self.net_box = self._add_code_block("ACTIVE NETWORK CONNECTIONS", height=4)
        self.path_box = self._add_code_block("EXECUTABLE PATH", height=3)
        self.hash_box = self._add_code_block("SHA-256 HASH", height=2)
        self.reasons_box = self._add_code_block("CLASSIFICATION & RISK NOTES", height=4)

        # Inspector Bottom Buttons
        btns = tk.Frame(self.insp_body, bg=SURFACE, pady=8)
        btns.pack(fill="x")
        self.insp_intel_btn = self._btn(
            btns, "Free Threat Intel Check (Hash)", self._action_threat_intel, bg=ACCENT, fg="#ffffff", border=False
        )
        self.insp_intel_btn.pack(fill="x", pady=3)
        self._btn(btns, "Search on Google", self._action_google_selected).pack(fill="x", pady=3)
        self._btn(btns, "Check on VirusTotal", self._action_vt_selected).pack(fill="x", pady=3)
        self._btn(btns, "Scan External IPs on VirusTotal", self._action_vt_ips, bg="#2b2414", fg=WARN_TEXT).pack(
            fill="x", pady=3
        )
        self.insp_stop_btn = self._btn(
            btns, "Stop Process", self._action_stop_selected, bg="#2d1719", fg=SUSP_TEXT
        )
        self.insp_stop_btn.pack(fill="x", pady=(6, 3))
        self.insp_del_btn = self._btn(
            btns, f"Stop & Move to {TRASH_LABEL}", self._action_delete_selected, bg=SUSP_RED, fg="#ffffff", border=False
        )
        self.insp_del_btn.pack(fill="x", pady=3)

    def _add_code_block(self, label_text: str, height: int = 3) -> tk.Text:
        tk.Label(
            self.insp_body, text=label_text, font=("Segoe UI", 7, "bold"), bg=SURFACE, fg=MUTED
        ).pack(anchor="w", pady=(10, 3))
        box = tk.Text(
            self.insp_body,
            height=height,
            bg=BG,
            fg="#c9d1d9",
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            font=("Consolas", 8),
            wrap="word",
            padx=8,
            pady=6,
        )
        box.pack(fill="x")
        box.config(state="disabled")
        return box

    def _set_text(self, box: tk.Text, value: str) -> None:
        box.config(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", value)
        box.config(state="disabled")

    def _show_inspector(self) -> None:
        if not self.inspector_visible:
            self.workspace.add(self.inspector_card, minsize=350)
            self.inspector_visible = True

    def _close_inspector(self) -> None:
        if self.inspector_visible:
            self.workspace.forget(self.inspector_card)
            self.inspector_visible = False
        self.selected_proc = None

    def _set_filter(self, key: str) -> None:
        self.current_filter = key
        for k, card in self.card_frames.items():
            card.configure(
                highlightbackground=ACCENT if k == key else BORDER,
                highlightthickness=2 if k == key else 1,
            )
        for k, btn in self.tab_buttons.items():
            btn.configure(
                bg=ACCENT if k == key else SURFACE,
                fg="#ffffff" if k == key else MUTED,
            )
        self._apply_filters()

    def _toggle_auto_refresh(self) -> None:
        if self.auto_refresh_var.get():
            self._schedule_auto_refresh()
        elif self.auto_refresh_job:
            self.after_cancel(self.auto_refresh_job)
            self.auto_refresh_job = None

    def _schedule_auto_refresh(self) -> None:
        if self.auto_refresh_var.get():
            self.refresh_processes(deep=False)
            self.auto_refresh_job = self.after(5000, self._schedule_auto_refresh)

    def refresh_processes(self, deep: bool = False) -> None:
        if self.is_loading:
            return
        self.is_loading = True
        self.status_var.set("Running Deep Threat Scan..." if deep else "Refreshing running processes...")
        if deep:
            self.deep_btn.config(state="disabled", text="Scanning...")

        def worker() -> None:
            try:
                procs = pi.list_processes(deep_scan=deep)
                self.after(0, lambda: self._on_processes_loaded(procs, deep))
            except Exception as exc:
                self.after(0, lambda: self._on_load_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_processes_loaded(self, procs: List[Dict[str, Any]], deep: bool) -> None:
        self.is_loading = False
        self.deep_btn.config(state="normal", text="Deep Threat Scan")
        self.processes = procs

        total = len(procs)
        win_c = sum(1 for p in procs if p["category"] == "windows")
        tp_c = sum(1 for p in procs if p["category"] == "third_party")
        susp_c = sum(1 for p in procs if p["category"] == "suspicious")

        self.card_values["all"].config(text=str(total))
        self.card_values["windows"].config(text=str(win_c))
        self.card_values["third_party"].config(text=str(tp_c))
        self.card_values["suspicious"].config(text=str(susp_c))

        self._apply_filters()
        if deep:
            self.status_var.set(f"Deep Threat Scan complete: {susp_c} suspicious process(es) flagged.")
        else:
            self.status_var.set(f"Loaded {total} processes ({win_c} Windows, {tp_c} Third-Party, {susp_c} Suspicious).")

    def _on_load_error(self, err: str) -> None:
        self.is_loading = False
        self.deep_btn.config(state="normal", text="Deep Threat Scan")
        self.status_var.set(f"Error: {err}")

    def _apply_filters(self) -> None:
        q = self.search_var.get().strip().lower()
        lst = [
            p
            for p in self.processes
            if (self.current_filter == "all" or p["category"] == self.current_filter)
            and (
                not q
                or q in p["name"].lower()
                or q in str(p["pid"])
                or q in (p.get("path") or "").lower()
                or q in (p.get("company") or "").lower()
            )
        ]

        sort_mode = self.sort_var.get()
        order = {"suspicious": 0, "third_party": 1, "windows": 2}
        if "Memory" in sort_mode and "Risk" not in sort_mode:
            lst.sort(key=lambda p: -p["memory_mb"])
        elif "Name" in sort_mode:
            lst.sort(key=lambda p: p["name"].lower())
        elif "PID" in sort_mode:
            lst.sort(key=lambda p: p["pid"])
        else:
            lst.sort(key=lambda p: (order.get(p["category"], 3), -p["risk_score"], -p["memory_mb"], p["name"].lower()))

        self.filtered = lst
        self.tree.delete(*self.tree.get_children())
        cat_labels = {"windows": SYS_ROW_LABEL, "third_party": "Third-Party", "suspicious": "Suspicious"}
        for p in lst:
            cat = p["category"]
            pub = p["company"] or (SYS_ROW_LABEL if cat == "windows" else "-")
            path_txt = p["path"] or ("Access denied (run as Admin to view)" if p["access_denied"] else "System / Kernel")
            risk_txt = f"{p['risk_score']}/100 ({p['severity'].upper()})"
            self.tree.insert(
                "",
                "end",
                iid=str(p["pid"]),
                values=(
                    p["name"],
                    p["pid"],
                    cat_labels.get(cat, cat),
                    risk_txt,
                    f"{p['memory_mb']:.1f} MB",
                    pub,
                    path_txt,
                ),
                tags=(cat,),
            )

    def _on_right_click(self, event: tk.Event) -> None:
        row_id = self.tree.identify_row(event.y)
        if row_id:
            self.tree.selection_set(row_id)
            self._on_select_row()
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _on_select_row(self, _event: Any = None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        pid = int(sel[0])
        proc = next((p for p in self.processes if p["pid"] == pid), None)
        if not proc:
            return
        self.selected_proc = proc
        self.selected_details = None
        self._show_inspector()
        self._render_inspector(proc, None)

        if proc.get("path"):
            def worker() -> None:
                d = pi.get_process_details(pid=pid, path=proc["path"])
                self.after(0, lambda: self._on_details_loaded(pid, d))

            threading.Thread(target=worker, daemon=True).start()

    def _on_details_loaded(self, pid: int, details: Dict[str, Any]) -> None:
        if self.selected_proc and self.selected_proc["pid"] == pid:
            self.selected_details = details
            self._render_inspector(self.selected_proc, details)

    def _render_inspector(
        self, proc: Dict[str, Any], details: Optional[Dict[str, Any]], intel_text: str = ""
    ) -> None:
        cat_labels = {"windows": SYS_ROW_LABEL, "third_party": "Third-Party", "suspicious": "Suspicious"}
        cat_colors = {"windows": WIN_BLUE, "third_party": THIRD_GREEN, "suspicious": SUSP_TEXT}
        cat = proc["category"]

        self.insp_name.config(text=proc["name"])
        self.insp_cat_badge.config(text=cat_labels.get(cat, cat), fg=cat_colors.get(cat, TEXT))

        self.insp_rows["Risk Score"].config(text=f"{proc['risk_score']}/100 ({proc['severity'].upper()})")
        self.insp_rows["PID / Parent"].config(text=f"{proc['pid']} (Parent: {proc.get('parent_name') or proc['ppid']})")
        self.insp_rows["Memory / Threads"].config(text=f"{proc['memory_mb']:.1f} MB ({proc['threads']} threads)")
        self.insp_rows["Publisher"].config(text=proc.get("company") or "-")
        self.insp_rows["Description"].config(text=proc.get("description") or "-")

        self._set_text(
            self.path_box,
            proc.get("path") or ("Access denied (Run as Admin)" if proc["access_denied"] else "System / Kernel"),
        )
        self._set_text(
            self.reasons_box,
            "\n".join(f"• {r}" for r in proc.get("reasons", [])) or "No findings.",
        )

        if details:
            ent = details.get("pe_analysis", {}).get("max_entropy", 0.0)
            self.insp_rows["File Size"].config(text=f"{details.get('file_size_kb', 0)} KB")
            self.insp_rows["PE Max Entropy"].config(text=f"{ent} / 8.0" if ent else "-")
            self.insp_rows["Digital Signature"].config(text=details.get("signature_status", "-"))
            self.insp_rows["Signer"].config(text=details.get("signer") or "-")
            self._set_text(self.hash_box, details.get("sha256") or "Unavailable")
            conns = details.get("net_connections", [])
            if conns:
                self._set_text(
                    self.net_box,
                    "\n".join(f"{c['proto']} {c['local']} -> {c['remote']} ({c['state']})" for c in conns[:10]),
                )
            else:
                self._set_text(self.net_box, "None detected")
        else:
            self.insp_rows["File Size"].config(text="-")
            self.insp_rows["PE Max Entropy"].config(text=f"{proc['max_entropy']} / 8.0" if proc.get("max_entropy") else "-")
            self.insp_rows["Digital Signature"].config(text="Checking..." if proc.get("path") else "N/A")
            self.insp_rows["Signer"].config(text="-")
            self._set_text(self.hash_box, "Computing..." if proc.get("path") else "Unavailable")
            self._set_text(self.net_box, "Loading connections..." if proc.get("net_count") else "None detected")

        self._set_text(
            self.intel_box,
            intel_text or 'Click "Free Threat Intel Check (Hash)" below to query SHA-256.',
        )

        self.insp_stop_btn.config(state="disabled" if proc["pid"] in (0, 4) else "normal")
        self.insp_del_btn.config(state="normal" if proc["can_delete"] else "disabled")
        self.insp_intel_btn.config(state="normal" if proc.get("path") else "disabled")

    def _require_selected(self) -> Optional[Dict[str, Any]]:
        if not self.selected_proc:
            messagebox.showinfo(APP_TITLE, "Please select a running process from the table first.")
            return None
        return self.selected_proc

    def _action_vt_selected(self) -> None:
        proc = self._require_selected()
        if not proc:
            return
        sha = (self.selected_details or {}).get("sha256", "")
        if not sha and proc.get("path"):
            sha = pi.get_file_sha256(proc["path"])
        webbrowser.open_new_tab(build_search_url("virustotal", proc["name"], sha))
        self.status_var.set(f"Opened VirusTotal report for {proc['name']}.")

    def _action_google_selected(self) -> None:
        proc = self._require_selected()
        if not proc:
            return
        webbrowser.open_new_tab(build_search_url("google", proc["name"]))
        self.status_var.set(f"Opened Google search for {proc['name']}.")

    def _action_vt_ips(self) -> None:
        proc = self._require_selected()
        if not proc:
            return
        conns = (self.selected_details or {}).get("net_connections", [])
        ips = []
        for c in conns:
            host = str(c.get("remote", "")).split(":")[0].strip("[]")
            if host and host not in ("0.0.0.0", "127.0.0.1", "::", "::1", "*") and host not in ips:
                ips.append(host)
        if not ips:
            messagebox.showinfo(APP_TITLE, f"No external remote IPs found for {proc['name']}.")
            return
        for ip in ips[:6]:
            webbrowser.open_new_tab(build_search_url("virustotal_ip", ip))
        self.status_var.set(f"Opened VirusTotal IP report(s) for {', '.join(ips[:6])}.")

    def _action_threat_intel(self) -> None:
        proc = self._require_selected()
        if not proc or not proc.get("path"):
            messagebox.showinfo(APP_TITLE, "No readable executable path for this process.")
            return
        self.status_var.set(f"Querying CIRCL Hashlookup & MalwareBazaar for {proc['name']}...")

        def worker() -> None:
            sha = (self.selected_details or {}).get("sha256") or pi.get_file_sha256(proc["path"])
            intel = td.check_free_threat_intel(sha)
            if not intel.get("ok"):
                msg = intel.get("error", "Lookup failed.")
            else:
                msg = (
                    f"Verdict: {intel['verdict'].upper()}\n"
                    f"CIRCL Hashlookup: {intel['circl_status']} {('(' + intel['circl_info'] + ')') if intel['circl_info'] else ''}\n"
                    f"MalwareBazaar: {intel['malwarebazaar_status']} {('(' + intel['malwarebazaar_info'] + ')') if intel['malwarebazaar_info'] else ''}"
                )
            self.after(0, lambda: (
                self._render_inspector(proc, self.selected_details, intel_text=msg),
                self.status_var.set(f"Threat intel check complete for {proc['name']}."),
            ))

        threading.Thread(target=worker, daemon=True).start()

    def _search_all_suspicious(self, engine: str) -> None:
        susp = [p for p in self.processes if p["category"] == "suspicious"]
        if not susp:
            messagebox.showinfo(APP_TITLE, "No suspicious processes are currently flagged!")
            return
        seen = set()
        opened = 0
        for p in susp:
            key = (p["name"].lower(), (p.get("path") or "").lower())
            if key in seen:
                continue
            seen.add(key)
            sha = pi.get_file_sha256(p["path"]) if (engine == "virustotal" and p.get("path")) else ""
            webbrowser.open_new_tab(build_search_url(engine, p["name"], sha))
            opened += 1
            if opened >= 10:
                break
        self.status_var.set(f"Opened {opened} {engine} tab(s) for suspicious processes.")

    def _action_stop_selected(self) -> None:
        proc = self._require_selected()
        if not proc:
            return
        if proc["pid"] in (0, 4):
            messagebox.showwarning(APP_TITLE, "Cannot terminate core Windows Kernel/Idle process.")
            return
        warn = (
            f"WARNING: '{proc['name']}' (PID {proc['pid']}) is a critical Windows system process.\nStopping it may crash your PC!\n\nForce stop anyway?"
            if proc["is_protected"]
            else f"Stop '{proc['name']}' (PID {proc['pid']})?"
        )
        if not messagebox.askyesno("Confirm Stop Process", warn):
            return
        ok, msg = pi.stop_process(proc["pid"], force=proc["is_protected"])
        if ok:
            messagebox.showinfo(APP_TITLE, msg)
        else:
            messagebox.showerror(APP_TITLE, msg)
        self.refresh_processes(deep=False)

    def _action_delete_selected(self) -> None:
        proc = self._require_selected()
        if not proc:
            return
        if not proc["can_delete"]:
            messagebox.showwarning(APP_TITLE, "Windows OS or protected system files cannot be deleted.")
            return
        confirm = messagebox.askyesnocancel(
            "Stop & Delete Running Program",
            f"Stop '{proc['name']}' (PID {proc['pid']}) and delete its file?\n\n{proc['path']}\n\n"
            f"Yes = Move to {TRASH_LABEL} (Recommended)\nNo = Permanently Delete\nCancel = Abort",
        )
        if confirm is None:
            return
        permanent = confirm is False
        ok, msg = pi.delete_running_program(proc["pid"], proc["path"], permanent=permanent)
        if ok:
            self._close_inspector()
            messagebox.showinfo(APP_TITLE, msg)
        else:
            messagebox.showerror(APP_TITLE, msg)
        self.refresh_processes(deep=False)

    def _open_more_menu(self) -> None:
        x = self.more_btn.winfo_rootx()
        y = self.more_btn.winfo_rooty() + self.more_btn.winfo_height() + 2
        self.more_menu.tk_popup(x, y)

    def _action_check_update(self, silent: bool = False) -> None:
        self.check_update_btn.config(state="disabled", text="Checking...")
        self.status_var.set("Checking for software updates...")

        def worker() -> None:
            res = updater.check_for_update()
            self.after(0, lambda: self._on_update_check_done(res, silent))

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_check_done(self, res: Dict[str, Any], silent: bool) -> None:
        self.check_update_btn.config(state="normal", text="Check Update")
        if res.get("ok") and res.get("update_available"):
            self.pending_update = res
            # Hide Check Update and show Install Update in its place
            self.check_update_btn.pack_forget()
            self.install_update_btn.config(text=f"Install Update (v{res['latest_version']})")
            self.install_update_btn.pack(side="left", padx=3, before=self.deep_btn)
            self.status_var.set(f"Update available: v{res['latest_version']} (current: v{res['current_version']}).")
            if not silent:
                notes = f"\n\nRelease notes:\n{res['notes']}" if res.get("notes") else ""
                messagebox.showinfo(
                    "Update Available",
                    f"A new version v{res['latest_version']} is available!{notes}\n\nClick 'Install Update' to update in-place.",
                )
            return

        # No update available or error -> keep Check Update visible!
        self.pending_update = None
        if not res.get("ok"):
            err = res.get("error", "Could not check for updates.")
            self.status_var.set(err)
            if not silent:
                messagebox.showwarning("Update Check", err)
        else:
            self.status_var.set(f"Up to date (v{res['current_version']}).")
            if not silent:
                messagebox.showinfo("No Update Available", f"You are already on the latest version (v{res['current_version']}).")

    def _action_install_update(self) -> None:
        if not self.pending_update:
            return
        info = self.pending_update
        notes = f"\n\n{info['notes']}" if info.get("notes") else ""
        if not messagebox.askyesno(
            "Install Update",
            f"Download and install WinTask Inspector v{info['latest_version']} now?{notes}\n\n"
            "The app will update in-place and restart automatically (no full installer needed).",
        ):
            return

        self.install_update_btn.config(state="disabled", text="Updating...")

        def worker() -> None:
            ok, msg = updater.download_and_apply_update(
                info,
                progress_cb=lambda s: self.after(0, lambda: self.status_var.set(s)),
            )
            self.after(0, lambda: self._on_update_applied(ok, msg))

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_applied(self, ok: bool, msg: str) -> None:
        if ok:
            self.status_var.set(msg)
            messagebox.showinfo("Update Ready", msg)
            self.destroy()
        else:
            self.install_update_btn.config(state="normal", text=f"Install Update (v{self.pending_update['latest_version']})")
            self.status_var.set(msg)
            messagebox.showerror("Update Failed", msg)

    def _relaunch_admin(self) -> None:
        if pi.IS_WINDOWS:
            if getattr(sys, "frozen", False):
                ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, "", os.path.dirname(sys.executable), 1)
            else:
                script = os.path.abspath(__file__)
                ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, f'"{script}"', os.path.dirname(script), 1)
            self.destroy()
        else:
            import subprocess
            cmd = ["pkexec", "env", f"DISPLAY={os.environ.get('DISPLAY', ':0')}", f"XAUTHORITY={os.environ.get('XAUTHORITY', '')}"]
            if getattr(sys, "frozen", False):
                cmd.append(sys.executable)
            else:
                cmd.extend([sys.executable, os.path.abspath(__file__)])
            try:
                subprocess.Popen(cmd)
                self.destroy()
            except Exception:
                messagebox.showinfo(APP_TITLE, "To run with root privileges on Linux, launch with: sudo python3 desktop_app.py")


if __name__ == "__main__":
    app = WinTaskDesktopApp()
    app.mainloop()
