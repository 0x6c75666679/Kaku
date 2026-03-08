"""
KAKU — Main Application Window  (v3)
• Multi-profile credential system: each profile has isolated findings/loot/notes
• Profile switcher panel in Session tab + quick-switch in top bar
• Bottom console removed (logs saved to session history only)
• Full profile CRUD: create / rename / duplicate / delete
"""
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
import threading
import json
import os
from datetime import datetime
from collections import defaultdict

from core.session import Session
from ui.theme import (BG, PANEL, CARD, BORDER, DIM, ACCENT, ACCENT2, ACCENT3,
                      MUTED, WARN, CRITICAL, HIGH, MEDIUM, LOW, TEXT, WHITE,
                      MONO_SM, BOLD, MONO_XL,
                      apply_ttk_style, output_box, write, clear_txt,
                      run_btn, sep, nav_btn, make_table, stat_card, page_header,
                      spinner_label, fix_readonly_combobox)

from modules.mod_identity   import IdentityModule
from modules.mod_iam        import IAMModule
from modules.mod_s3         import S3Module
from modules.mod_ec2        import EC2Module
from modules.mod_secrets    import SecretsModule
from modules.mod_cloudtrail import CloudTrailModule
from modules.mod_credaudit  import CredAuditModule
from modules.mod_misc       import (LambdaModule, RDSModule, NetworkModule,
                                    GuardDutyModule, PrivescModule)
from modules.mod_extras     import KMSModule, CloudWatchModule, SNSSQSModule, ContainersModule

_SEV_TAG = {
    "CRITICAL": "error",
    "HIGH":     "warn",
    "MEDIUM":   "warn",
    "LOW":      "ok",
    "INFO":     "info",
}


class KakuApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("KAKU — AWS Security Framework")
        self.geometry("1440x900")
        self.minsize(1200, 750)
        self.configure(bg=BG)
        self.resizable(True, True)

        self.session  = Session()
        self._active  = None
        self._lock    = threading.Lock()

        apply_ttk_style()
        self._build_ui()
        self._bind_shortcuts()
        self._switch("dashboard")
        self._tick()

    def run_async(self, work_fn, done_fn=None):
        """Run work_fn in a background thread. Keeps UI responsive during scans.
        When done, call done_fn(result, error) on main thread. error is None on success."""
        def run():
            try:
                result = work_fn()
                self.after(0, lambda: done_fn(result, None) if done_fn else None)
            except Exception as e:
                self.after(0, lambda: done_fn(None, e) if done_fn else self._log(str(e), "error"))
        threading.Thread(target=run, daemon=True).start()

    # ─── KEYBOARD SHORTCUTS ───────────────────────────────────────────────
    def _bind_shortcuts(self):
        self.bind_all("<Control-d>", lambda _: self._switch("dashboard"))
        self.bind_all("<Control-f>", lambda _: self._switch("findings"))
        self.bind_all("<Control-n>", lambda _: self._switch("notes"))
        self.bind_all("<Control-s>", lambda _: self._switch("session"))

    # ─── TOP BAR ──────────────────────────────────────────────────────────
    def _build_ui(self):
        # Accent stripe
        tk.Frame(self, bg=ACCENT, height=3).pack(fill="x")

        top = tk.Frame(self, bg=PANEL, height=56)
        top.pack(fill="x")
        top.pack_propagate(False)

        # Brand
        brand = tk.Frame(top, bg=PANEL)
        brand.pack(side="left", padx=12)
        tk.Label(brand, text="KAKU", bg=PANEL, fg=ACCENT,
                 font=("Courier", 20, "bold")).pack(side="left")
        tk.Label(brand, text=" AWS Security Framework",
                 bg=PANEL, fg=MUTED, font=("Courier", 10)).pack(side="left", pady=6)

        # Right controls
        right = tk.Frame(top, bg=PANEL)
        right.pack(side="right", padx=14)

        # ── Profile switcher (top bar) ──────────────────────────────────
        tk.Label(right, text="Profile:", bg=PANEL, fg=MUTED, font=MONO_SM).pack(side="left")
        self._profile_var = tk.StringVar(value=self.session.active_profile_name)
        self._profile_cb = ttk.Combobox(right, textvariable=self._profile_var,
                                         values=self.session.profile_names,
                                         width=16, font=MONO_SM, state="readonly",
                                         style="Accent.TCombobox")
        fix_readonly_combobox(self._profile_cb)
        self._profile_cb.pack(side="left", padx=(4, 2))
        self._profile_cb.bind("<<ComboboxSelected>>", self._on_profile_switch)

        tk.Button(right, text="＋", bg=DIM, fg=ACCENT, font=("Courier", 12, "bold"),
                  relief="flat", cursor="hand2", width=2,
                  command=self._new_profile_dialog).pack(side="left", padx=(2, 8))

        sep(right, vertical=True).pack(side="left", fill="y", padx=6, pady=8)

        # ── Region selector ──────────────────────────────────────────────
        tk.Label(right, text="Region:", bg=PANEL, fg=MUTED, font=MONO_SM).pack(side="left")
        self._region_var = tk.StringVar(value=self.session.region)
        regions = [
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "ca-central-1", "eu-west-1", "eu-west-2", "eu-central-1",
            "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "sa-east-1",
        ]
        cb = ttk.Combobox(right, textvariable=self._region_var, values=regions,
                          width=14, font=MONO_SM, state="readonly",
                          style="Accent.TCombobox")
        fix_readonly_combobox(cb)
        cb.pack(side="left", padx=6)
        cb.bind("<<ComboboxSelected>>", self._on_region)

        sep(right, vertical=True).pack(side="left", fill="y", padx=10, pady=8)

        self._status = tk.Label(right, text="● READY", bg=PANEL, fg=ACCENT, font=BOLD)
        self._status.pack(side="left", padx=(0, 8))
        self._clock  = tk.Label(right, bg=PANEL, fg=MUTED, font=MONO_SM)
        self._clock.pack(side="left")

        sep(self).pack(fill="x")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)

        # ─── Sidebar ──────────────────────────────────────────────────────
        sidebar = tk.Frame(body, bg=PANEL, width=210)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="  v3.0", bg=PANEL, fg=MUTED,
                 font=("Courier", 7)).pack(anchor="e", padx=6, pady=(6, 0))

        # Active profile badge in sidebar
        self._sidebar_profile = tk.Label(sidebar, text="", bg=DIM, fg=ACCENT,
                                          font=("Courier", 8, "bold"), anchor="w",
                                          padx=10, pady=4)
        self._sidebar_profile.pack(fill="x", padx=6, pady=(2, 0))
        self._update_sidebar_profile()

        self._nav = {}
        sections = [
            ("CORE", [
                ("⬡  DASHBOARD",   "dashboard"),
                ("◈  SESSION",     "session"),
                ("◈  IDENTITY",    "identity"),
                ("◈  CRED AUDIT",  "credaudit"),
                ("◈  PRIVESC",     "privesc"),
            ]),
            ("AWS SERVICES", [
                ("▸  IAM ENUM",    "iam"),
                ("▸  S3 AUDIT",    "s3"),
                ("▸  EC2 ENUM",    "ec2"),
                ("▸  RDS",         "rds"),
                ("▸  LAMBDA",      "lambda"),
                ("▸  NETWORK",     "network"),
                ("▸  SECRETS",     "secrets"),
                ("▸  KMS",         "kms"),
                ("▸  SNS / SQS",   "snssqs"),
                ("▸  ECS / EKS",   "containers"),
            ]),
            ("MONITORING", [
                ("▸  CLOUDTRAIL",  "cloudtrail"),
                ("▸  CLOUDWATCH",  "cloudwatch"),
                ("▸  GUARDDUTY",   "guardduty"),
            ]),
            ("RESULTS", [
                ("⬡  FINDINGS",    "findings"),
                ("⬡  LOOT",        "loot"),
                ("⬡  NOTES",       "notes"),
            ]),
        ]
        for section_label, items in sections:
            tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=8, pady=(10, 0))
            tk.Label(sidebar, text=f"  {section_label}",
                     bg=PANEL, fg=MUTED,
                     font=("Courier", 7, "bold")).pack(anchor="w", pady=(4, 2))
            for label, key in items:
                btn = nav_btn(sidebar, f"  {label}", lambda k=key: self._switch(k))
                btn.pack(fill="x")
                self._nav[key] = btn

        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=8, pady=(12, 0))
        self._badge = tk.Label(sidebar, text="0 findings", bg=PANEL, fg=MUTED,
                               font=("Courier", 8))
        self._badge.pack(anchor="w", padx=14, pady=(4, 0))
        self._mod_badge = tk.Label(sidebar, text="0 modules run", bg=PANEL, fg=MUTED,
                                   font=("Courier", 8))
        self._mod_badge.pack(anchor="w", padx=14, pady=(2, 8))

        # ─── Content area ─────────────────────────────────────────────────
        self.content = tk.Frame(body, bg=BG)
        self.content.pack(fill="both", expand=True)

        # ─── Build all tabs ───────────────────────────────────────────────
        self._tabs = {}
        self._build_dashboard()
        self._build_session_tab()
        self._build_findings_tab()
        self._build_loot_tab()
        self._build_notes_tab()

        mods = [
            ("identity",   IdentityModule),
            ("iam",        IAMModule),
            ("s3",         S3Module),
            ("ec2",        EC2Module),
            ("secrets",    SecretsModule),
            ("cloudtrail", CloudTrailModule),
            ("credaudit",  CredAuditModule),
            ("lambda",     LambdaModule),
            ("rds",        RDSModule),
            ("network",    NetworkModule),
            ("guardduty",  GuardDutyModule),
            ("privesc",    PrivescModule),
            ("kms",        KMSModule),
            ("cloudwatch", CloudWatchModule),
            ("snssqs",     SNSSQSModule),
            ("containers", ContainersModule),
        ]
        for key, cls in mods:
            tab = cls(self.content, self.session, self._log, self._add_finding, self.run_async)
            tab.place(in_=self.content, x=0, y=0, relwidth=1, relheight=1)
            self._tabs[key] = tab

    # ─── Profile helpers ────────────────────────────────────────────────
    def _update_sidebar_profile(self):
        name = self.session.active_profile_name
        ak   = self.session.access_key
        indicator = "●" if ak else "○"
        self._sidebar_profile.config(text=f"  {indicator}  {name}")

    def _refresh_profile_combo(self):
        names = self.session.profile_names
        self._profile_cb.config(values=names)
        self._profile_var.set(self.session.active_profile_name)

    def _on_profile_switch(self, event=None):
        name = self._profile_var.get()
        if name == self.session.active_profile_name:
            return
        try:
            self.session.switch_profile(name)
        except KeyError as e:
            messagebox.showerror("Error", str(e))
            return
        self._after_profile_change()

    def _after_profile_change(self):
        """Refresh all UI elements after a profile switch."""
        self._refresh_profile_combo()
        self._update_sidebar_profile()
        # Update region selector to reflect new profile
        self._region_var.set(self.session.region)
        # Refresh all result tabs
        self._refresh_dashboard()
        self._refresh_findings()
        self._refresh_loot()
        # Reload notes
        self._notes_txt.delete("1.0", "end")
        self._notes_txt.insert("1.0", self.session.data.get("notes", ""))
        # Reload session tab fields
        self._reload_session_fields()
        # Update badges
        n = len(self.session.findings)
        self._badge.config(
            text=f"{n} finding{'s' if n != 1 else ''}",
            fg=CRITICAL if n > 5 else WARN if n > 0 else MUTED)
        m = self.session.modules_run
        self._mod_badge.config(text=f"{m} module{'s' if m != 1 else ''} run")
        self._log(f"Switched to profile: {self.session.active_profile_name}", "info")

    def _new_profile_dialog(self):
        name = simpledialog.askstring("New Profile",
                                       "Enter a name for the new profile:",
                                       parent=self)
        if not name:
            return
        try:
            self.session.create_profile(name)
            self._after_profile_change()
            messagebox.showinfo("Profile Created",
                                f"Profile '{name}' created and activated.\nAdd credentials in the SESSION tab.")
        except ValueError as e:
            messagebox.showerror("Error", str(e))

    def _on_region(self, event=None):
        r = self._region_var.get()
        self.session.data["region"] = r
        self.session.save()
        self._log(f"Region → {r}", "info")

    # ─── Logging (no UI console; saved to history only) ───────────────────
    def _log(self, msg, tag="data"):
        self.session.log(msg)

    # ─── Findings ───────────────────────────────────────────────────────────
    def _add_finding(self, severity, module, title, detail, resource=""):
        f = self.session.add_finding(severity, module, title, detail, resource)
        n = len(self.session.findings)
        self.after(0, lambda: self._badge.config(
            text=f"{n} finding{'s' if n != 1 else ''}",
            fg=CRITICAL if n > 5 else WARN if n > 0 else MUTED))
        self.after(0, self._refresh_dashboard)
        return f

    # ─── Module counter helper ───────────────────────────────────────────────
    def _increment_modules_run(self):
        n = self.session.increment_modules_run()
        self.after(0, lambda: (
            self._mod_badge.config(text=f"{n} module{'s' if n != 1 else ''} run"),
            self._d_modules.config(text=str(n)),
        ))

    # ─── Navigation ─────────────────────────────────────────────────────────
    def _switch(self, key):
        if self._active:
            self._nav[self._active].config(bg=PANEL, fg=MUTED)
        self._active = key
        self._nav[key].config(bg=DIM, fg=ACCENT)
        self._tabs[key].lift()
        if key == "findings":
            self._refresh_findings()
        elif key == "loot":
            self._refresh_loot()
        elif key == "dashboard":
            self._refresh_dashboard()

    # ─── Clock ──────────────────────────────────────────────────────────────
    def _tick(self):
        self._clock.config(text=datetime.now().strftime("  %Y-%m-%d  %H:%M:%S"))
        self.after(1000, self._tick)

    # ════════════════════════════════════════════════════════════════════════
    # DASHBOARD
    # ════════════════════════════════════════════════════════════════════════
    def _build_dashboard(self):
        tab = tk.Frame(self.content, bg=BG)
        tab.place(in_=self.content, x=0, y=0, relwidth=1, relheight=1)
        self._tabs["dashboard"] = tab

        page_header(tab, "KAKU DASHBOARD", "— AWS Security Assessment Framework")
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        # ── Stat cards ──
        cards = tk.Frame(body, bg=BG)
        cards.pack(fill="x", pady=(0, 14))

        cf, self._d_findings = stat_card(cards, "FINDINGS",    "0", CRITICAL)
        cf.pack(side="left", fill="x", expand=True, padx=(0, 8))
        cm, self._d_modules  = stat_card(cards, "MODULES RUN", str(self.session.modules_run), ACCENT2)
        cm.pack(side="left", fill="x", expand=True, padx=(0, 8))
        cl, self._d_loot     = stat_card(cards, "LOOT ITEMS",  "0", ACCENT)
        cl.pack(side="left", fill="x", expand=True, padx=(0, 8))
        cr, self._d_region   = stat_card(cards, "REGION", self.session.region, WARN)
        cr.pack(side="left", fill="x", expand=True)

        mid = tk.Frame(body, bg=BG)
        mid.pack(fill="both", expand=True)

        # ── Quick launch ──
        ql = tk.Frame(mid, bg=CARD, padx=16, pady=14, width=240)
        ql.pack(side="left", fill="y", padx=(0, 12))
        ql.pack_propagate(False)
        tk.Label(ql, text="QUICK LAUNCH", bg=CARD, fg=ACCENT, font=BOLD).pack(anchor="w")
        sep(ql).pack(fill="x", pady=8)
        for label, key in [
            ("◈  Identity / WhoAmI", "identity"),
            ("◈  IAM Enum",          "iam"),
            ("◈  S3 Audit",          "s3"),
            ("◈  EC2 Enum",          "ec2"),
            ("◈  PrivEsc Check",     "privesc"),
            ("◈  Credential Audit",  "credaudit"),
            ("◈  GuardDuty",         "guardduty"),
            ("◈  CloudTrail",        "cloudtrail"),
            ("◈  Secrets",           "secrets"),
            ("◈  KMS",               "kms"),
        ]:
            btn = tk.Button(ql, text=label, anchor="w",
                            bg=DIM, fg=TEXT, font=MONO_SM,
                            relief="flat", cursor="hand2",
                            activebackground=BORDER, activeforeground=ACCENT,
                            padx=8, pady=5,
                            command=lambda k=key: self._switch(k))
            btn.pack(fill="x", pady=1)
            from ui.theme import _bind_hover
            _bind_hover(btn, BORDER, DIM, ACCENT, TEXT)

        # ── Severity breakdown ──
        sev_frame = tk.Frame(ql, bg=CARD)
        sev_frame.pack(fill="x", pady=(14, 0))
        tk.Label(sev_frame, text="SEVERITY BREAKDOWN", bg=CARD,
                 fg=MUTED, font=("Courier", 7, "bold")).pack(anchor="w")
        self._sev_bars = {}
        for sev, color in [("CRITICAL", CRITICAL), ("HIGH", HIGH),
                           ("MEDIUM", MEDIUM), ("LOW", LOW)]:
            row = tk.Frame(sev_frame, bg=CARD)
            row.pack(fill="x", pady=1)
            tk.Label(row, text=f"{sev:<8}", bg=CARD, fg=color,
                     font=("Courier", 7, "bold"), width=9, anchor="w").pack(side="left")
            cnt_lbl = tk.Label(row, text="0", bg=CARD, fg=color, font=("Courier", 8))
            cnt_lbl.pack(side="left")
            self._sev_bars[sev] = cnt_lbl

        # ── Recent findings ──
        rf = tk.Frame(mid, bg=CARD, padx=14, pady=14)
        rf.pack(side="left", fill="both", expand=True)
        hrow = tk.Frame(rf, bg=CARD)
        hrow.pack(fill="x")
        tk.Label(hrow, text="RECENT FINDINGS", bg=CARD, fg=ACCENT, font=BOLD).pack(side="left")
        tk.Button(hrow, text="View All →", bg=CARD, fg=ACCENT2, font=MONO_SM,
                  relief="flat", cursor="hand2",
                  command=lambda: self._switch("findings")).pack(side="right")
        sep(rf).pack(fill="x", pady=8)
        fcols   = ["SEV", "MODULE", "TITLE", "RESOURCE"]
        fwidths = [80, 110, 300, 200]
        ff, self._d_ftree = make_table(rf, fcols, fwidths, 16)
        ff.pack(fill="both", expand=True)

    def _refresh_dashboard(self):
        findings = self.session.findings
        n        = len(findings)
        loot     = sum(len(v) for v in self.session.loot.values())
        mods     = self.session.modules_run

        self._d_findings.config(text=str(n),
                                fg=CRITICAL if n > 5 else WARN if n > 0 else MUTED)
        self._d_loot.config(text=str(loot))
        self._d_region.config(text=self.session.region)
        self._d_modules.config(text=str(mods))

        counts = defaultdict(int)
        for f in findings:
            counts[f["severity"]] += 1
        for sev, lbl in self._sev_bars.items():
            lbl.config(text=str(counts[sev]))

        for item in self._d_ftree.get_children():
            self._d_ftree.delete(item)
        for f in reversed(findings[-20:]):
            sev = f["severity"]
            self._d_ftree.insert("", "end",
                values=[sev, f["module"], f["title"][:50], f.get("resource", "")[:38]],
                tags=(sev.lower(),))

    # ════════════════════════════════════════════════════════════════════════
    # SESSION TAB  (with profile manager)
    # ════════════════════════════════════════════════════════════════════════
    def _build_session_tab(self):
        tab = tk.Frame(self.content, bg=BG)
        tab.place(in_=self.content, x=0, y=0, relwidth=1, relheight=1)
        self._tabs["session"] = tab

        page_header(tab, "SESSION MANAGER", "— AWS credentials & profiles  [Ctrl+S]")

        # Scrollable body
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        # ── Two-column layout ──
        cols = tk.Frame(body, bg=BG)
        cols.pack(fill="both", expand=True)

        left  = tk.Frame(cols, bg=BG)
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))
        right = tk.Frame(cols, bg=BG, width=280)
        right.pack(side="left", fill="y")
        right.pack_propagate(False)

        # ══ LEFT: Profile list + CRUD ═════════════════════════════════════
        pl_card = tk.Frame(left, bg=CARD, padx=16, pady=14)
        pl_card.pack(fill="x", pady=(0, 10))

        hrow = tk.Frame(pl_card, bg=CARD)
        hrow.pack(fill="x")
        tk.Label(hrow, text="PROFILES", bg=CARD, fg=ACCENT, font=BOLD).pack(side="left")

        btn_grp = tk.Frame(hrow, bg=CARD)
        btn_grp.pack(side="right")
        run_btn(btn_grp, "＋ New",       self._prof_new,       ACCENT).pack(side="left", padx=2)
        run_btn(btn_grp, "⎘ Duplicate",  self._prof_duplicate,  ACCENT2).pack(side="left", padx=2)
        run_btn(btn_grp, "✎ Rename",     self._prof_rename,     ACCENT2).pack(side="left", padx=2)
        run_btn(btn_grp, "✕ Delete",     self._prof_delete,     ACCENT3).pack(side="left", padx=2)

        sep(pl_card).pack(fill="x", pady=8)

        # Profile listbox
        lbox_frame = tk.Frame(pl_card, bg=CARD)
        lbox_frame.pack(fill="x")
        self._prof_list = tk.Listbox(
            lbox_frame, bg=DIM, fg=TEXT, font=("Courier", 10),
            selectbackground=BORDER, selectforeground=ACCENT,
            relief="flat", bd=0, height=6, activestyle="none",
        )
        sb = tk.Scrollbar(lbox_frame, command=self._prof_list.yview,
                          bg=PANEL, troughcolor=DIM, width=8)
        self._prof_list.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._prof_list.pack(fill="x", expand=True)
        self._prof_list.bind("<<ListboxSelect>>", self._prof_list_select)
        self._refresh_prof_list()

        run_btn(pl_card, "🔀  Switch to Selected Profile",
                self._prof_switch_selected, ACCENT).pack(fill="x", pady=(8, 0))

        # ══ LEFT: Credentials for active profile ════════════════════════════
        cred_card = tk.Frame(left, bg=CARD, padx=16, pady=14)
        cred_card.pack(fill="x")

        tk.Label(cred_card, text="CREDENTIALS", bg=CARD, fg=ACCENT, font=BOLD).pack(anchor="w")
        sep(cred_card).pack(fill="x", pady=8)

        # Active profile banner
        self._cred_profile_lbl = tk.Label(
            cred_card, text="", bg=DIM, fg=ACCENT,
            font=("Courier", 9, "bold"), anchor="w", padx=8, pady=4)
        self._cred_profile_lbl.pack(fill="x", pady=(0, 8))
        self._update_cred_banner()

        self._sf = {}
        for field_label, key, hidden in [
            ("Access Key ID",     "access_key",    False),
            ("Secret Access Key", "secret_key",    True),
            ("Session Token",     "session_token", True),
            ("Account ID",        "account_id",    False),
            ("AWS Profile Name",  "profile_name",  False),
        ]:
            row = tk.Frame(cred_card, bg=CARD)
            row.pack(fill="x", pady=3)
            tk.Label(row, text=f"{field_label}:", bg=CARD, fg=MUTED,
                     font=MONO_SM, width=20, anchor="w").pack(side="left")
            e = tk.Entry(row, bg=DIM, fg=ACCENT2, font=("Courier", 10),
                         insertbackground=ACCENT, relief="flat", bd=4,
                         show="*" if hidden else "")
            e.insert(0, self.session.data.get(key, ""))
            e.pack(side="left", fill="x", expand=True, ipady=5)
            self._sf[key] = e

        btn_row = tk.Frame(cred_card, bg=CARD)
        btn_row.pack(fill="x", pady=(12, 0))
        run_btn(btn_row, "💾  Save",      self._sess_save,  ACCENT).pack(side="left", padx=(0, 8))
        run_btn(btn_row, "🗑  Clear",     self._sess_clear, ACCENT3).pack(side="left", padx=(0, 8))
        run_btn(btn_row, "📋  Load Env", self._sess_env,   ACCENT2).pack(side="left")

        # ══ RIGHT: Session info + region ════════════════════════════════════
        info_card = tk.Frame(right, bg=CARD, padx=16, pady=14)
        info_card.pack(fill="x", pady=(0, 10))
        tk.Label(info_card, text="ACTIVE SESSION", bg=CARD, fg=ACCENT, font=BOLD).pack(anchor="w")
        sep(info_card).pack(fill="x", pady=8)
        of, self._sess_out = output_box(info_card, height=9)
        of.pack(fill="x")
        self._show_session_info()

        # Region (per-profile)
        reg_card = tk.Frame(right, bg=CARD, padx=16, pady=14)
        reg_card.pack(fill="x")
        tk.Label(reg_card, text="REGION (this profile)", bg=CARD, fg=ACCENT, font=BOLD).pack(anchor="w")
        sep(reg_card).pack(fill="x", pady=8)
        regions = [
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "ca-central-1", "eu-west-1", "eu-west-2", "eu-central-1",
            "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "sa-east-1",
        ]
        self._sess_region_var = tk.StringVar(value=self.session.region)
        rcb = ttk.Combobox(reg_card, textvariable=self._sess_region_var,
                           values=regions, width=18, font=MONO_SM, state="readonly",
                           style="Accent.TCombobox")
        fix_readonly_combobox(rcb)
        rcb.pack(anchor="w")
        rcb.bind("<<ComboboxSelected>>", self._on_sess_region)
        tk.Label(reg_card, text="Saved with this profile only.",
                 bg=CARD, fg=MUTED, font=("Courier", 7)).pack(anchor="w", pady=(4, 0))

    # ── Profile CRUD helpers ──────────────────────────────────────────────
    def _refresh_prof_list(self):
        self._prof_list.delete(0, "end")
        active = self.session.active_profile_name
        for i, name in enumerate(self.session.profile_names):
            label = f"  ● {name}" if name == active else f"  ○ {name}"
            ak = self.session._profiles[name].get("access_key", "")
            label += "  [creds set]" if ak else ""
            self._prof_list.insert("end", label)
            if name == active:
                self._prof_list.itemconfig(i, fg=ACCENT, selectforeground=ACCENT)
                self._prof_list.selection_set(i)

    def _prof_list_select(self, _event=None):
        pass  # selection handled on button click

    def _get_selected_profile(self):
        sel = self._prof_list.curselection()
        if not sel:
            messagebox.showwarning("No Selection", "Select a profile from the list first.")
            return None
        return self.session.profile_names[sel[0]]

    def _prof_switch_selected(self):
        name = self._get_selected_profile()
        if not name:
            return
        self.session.switch_profile(name)
        self._after_profile_change()

    def _prof_new(self):
        name = simpledialog.askstring("New Profile", "Profile name:", parent=self)
        if not name:
            return
        try:
            self.session.create_profile(name)
            self._after_profile_change()
            messagebox.showinfo("Created", f"Profile '{name}' created and activated.")
        except ValueError as e:
            messagebox.showerror("Error", str(e))

    def _prof_duplicate(self):
        name = self._get_selected_profile()
        if not name:
            return
        new_name = simpledialog.askstring("Duplicate Profile",
                                           f"New name for copy of '{name}':", parent=self)
        if not new_name:
            return
        try:
            self.session.duplicate_profile(name, new_name)
            self._after_profile_change()
            messagebox.showinfo("Duplicated",
                                f"Profile '{new_name}' created with same credentials.\nFindings/loot start fresh.")
        except (ValueError, KeyError) as e:
            messagebox.showerror("Error", str(e))

    def _prof_rename(self):
        name = self._get_selected_profile()
        if not name:
            return
        new_name = simpledialog.askstring("Rename Profile",
                                           f"New name for '{name}':", parent=self)
        if not new_name:
            return
        try:
            self.session.rename_profile(name, new_name)
            self._after_profile_change()
        except (ValueError, KeyError) as e:
            messagebox.showerror("Error", str(e))

    def _prof_delete(self):
        name = self._get_selected_profile()
        if not name:
            return
        if not messagebox.askyesno("Delete Profile",
                                    f"Delete profile '{name}' and all its data?"):
            return
        try:
            self.session.delete_profile(name)
            self._after_profile_change()
        except (ValueError, KeyError) as e:
            messagebox.showerror("Error", str(e))

    def _update_cred_banner(self):
        name = self.session.active_profile_name
        ak   = self.session.access_key
        status = "● credentials set" if ak else "○ no credentials"
        self._cred_profile_lbl.config(
            text=f"  Active profile: {name}   {status}",
            fg=ACCENT if ak else WARN)

    def _reload_session_fields(self):
        for key, entry in self._sf.items():
            entry.delete(0, "end")
            entry.insert(0, self.session.data.get(key, ""))
        self._sess_region_var.set(self.session.region)
        self._update_cred_banner()
        self._refresh_prof_list()
        self._show_session_info()

    def _on_sess_region(self, event=None):
        r = self._sess_region_var.get()
        self.session.data["region"] = r
        self._region_var.set(r)
        self.session.save()

    def _sess_save(self):
        for key, entry in self._sf.items():
            self.session.data[key] = entry.get()
        self.session.save()
        self._show_session_info()
        self._update_cred_banner()
        self._refresh_prof_list()
        self._update_sidebar_profile()
        messagebox.showinfo("Saved", f"Credentials saved to profile '{self.session.active_profile_name}'.")

    def _sess_clear(self):
        if messagebox.askyesno("Clear", "Clear all credentials for this profile?"):
            self.session.clear_credentials()
            for e in self._sf.values():
                e.delete(0, "end")
            self._update_cred_banner()
            self._refresh_prof_list()
            self._update_sidebar_profile()

    def _sess_env(self):
        for env_key, field_key in [
            ("AWS_ACCESS_KEY_ID",     "access_key"),
            ("AWS_SECRET_ACCESS_KEY", "secret_key"),
            ("AWS_SESSION_TOKEN",     "session_token"),
            ("AWS_DEFAULT_REGION",    "region"),
        ]:
            val = os.environ.get(env_key, "")
            if val and field_key in self._sf:
                self._sf[field_key].delete(0, "end")
                self._sf[field_key].insert(0, val)
            elif val == "" and field_key == "region" and env_key == "AWS_DEFAULT_REGION":
                pass
        messagebox.showinfo("Loaded", "Credentials loaded from environment variables.\nClick Save to store them.")

    def _show_session_info(self):
        clear_txt(self._sess_out)
        d  = self.session.data
        ak = d.get("access_key", "")
        write(self._sess_out, f"  Profile    : {self.session.active_profile_name}\n")
        write(self._sess_out,
              f"  Access Key : {ak[:8]}… (set)\n" if ak else "  Access Key : Not set\n",
              "ok" if ak else "warn")
        write(self._sess_out, f"  Account ID : {d.get('account_id', 'Not set')}\n")
        write(self._sess_out, f"  Region     : {d.get('region', 'us-east-1')}\n")
        write(self._sess_out, f"  ARN        : {d.get('arn', 'Not identified')}\n", "muted")
        write(self._sess_out, f"  Findings   : {len(self.session.findings)}\n")
        write(self._sess_out, f"  Loot items : {sum(len(v) for v in self.session.loot.values())}\n")
        write(self._sess_out, f"  Modules run: {self.session.modules_run}\n")

    # ════════════════════════════════════════════════════════════════════════
    # FINDINGS TAB
    # ════════════════════════════════════════════════════════════════════════
    def _build_findings_tab(self):
        tab = tk.Frame(self.content, bg=BG)
        tab.place(in_=self.content, x=0, y=0, relwidth=1, relheight=1)
        self._tabs["findings"] = tab

        page_header(tab, "FINDINGS", "— Security findings for active profile  [Ctrl+F]")
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 8))
        run_btn(btn_row, "↻  Refresh",     self._refresh_findings,    ACCENT2).pack(side="left", padx=(0, 6))
        run_btn(btn_row, "💾  Export .md", self._export_findings_md,  ACCENT).pack(side="left", padx=(0, 6))
        run_btn(btn_row, "💾  Export JSON",self._export_findings_json, ACCENT).pack(side="left", padx=(0, 6))
        run_btn(btn_row, "🗑  Clear",      self._clear_findings,      ACCENT3).pack(side="left")

        flt = tk.Frame(body, bg=BG)
        flt.pack(fill="x", pady=(0, 6))
        tk.Label(flt, text="Filter:", bg=BG, fg=MUTED, font=MONO_SM).pack(side="left")
        self._findings_filter = tk.StringVar(value="ALL")
        for sev in ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            tk.Radiobutton(flt, text=sev, variable=self._findings_filter,
                           value=sev, bg=BG, fg=MUTED,
                           selectcolor=BG, activebackground=BG,
                           font=MONO_SM,
                           command=self._refresh_findings).pack(side="left", padx=6)

        self._findings_summary = tk.Label(body, text="", bg=BG, fg=MUTED, font=("Courier", 8))
        self._findings_summary.pack(anchor="w", pady=(0, 4))

        fcols   = ["ID", "Time", "Severity", "Module", "Title", "Resource"]
        fwidths = [70, 140, 85, 105, 310, 200]
        ff, self._f_tree = make_table(body, fcols, fwidths, 18)
        ff.pack(fill="both", expand=True)

        detail = tk.Frame(body, bg=CARD, padx=14, pady=10)
        detail.pack(fill="x", pady=(8, 0))
        tk.Label(detail, text="DETAIL", bg=CARD, fg=MUTED,
                 font=("Courier", 8, "bold")).pack(anchor="w")
        self._f_detail = tk.Label(
            detail, text="Select a finding above.",
            bg=CARD, fg=MUTED, font=MONO_SM,
            justify="left", anchor="w", wraplength=1000)
        self._f_detail.pack(anchor="w", pady=(4, 0))
        self._f_tree.bind("<<TreeviewSelect>>", self._on_finding_sel)

    def _on_finding_sel(self, _event=None):
        sel = self._f_tree.selection()
        if not sel:
            return
        fid = str(self._f_tree.item(sel[0])["values"][0])
        for f in self.session.findings:
            if f["id"] == fid:
                from ui.theme import SEV_COLOR
                color = SEV_COLOR.get(f["severity"], WARN)
                self._f_detail.config(
                    text=(f"[{f['severity']}]  {f['title']}\n"
                          f"Detail   : {f['detail']}\n"
                          f"Resource : {f.get('resource', '—')}"),
                    fg=color)
                break

    def _refresh_findings(self):
        filt     = self._findings_filter.get()
        findings = self.session.findings
        counts   = defaultdict(int)
        for item in self._f_tree.get_children():
            self._f_tree.delete(item)
        for f in findings:
            counts[f["severity"]] += 1
            if filt != "ALL" and f["severity"] != filt:
                continue
            self._f_tree.insert("", "end", values=[
                f["id"], f["ts"][:16], f["severity"], f["module"],
                f["title"][:54], f.get("resource", "")[:40]],
                tags=(f["severity"].lower(),))
        self._findings_summary.config(
            text=(f"  Profile: {self.session.active_profile_name}  |  "
                  f"Total: {len(findings)}  |  "
                  f"Critical: {counts['CRITICAL']}  "
                  f"High: {counts['HIGH']}  "
                  f"Medium: {counts['MEDIUM']}  "
                  f"Low: {counts['LOW']}"),
            fg=CRITICAL if counts["CRITICAL"] else WARN if counts["HIGH"] else ACCENT)

    def _export_findings_md(self):
        if not self.session.findings:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".md",
            initialfile=f"kaku_{self.session.active_profile_name}_findings.md",
            filetypes=[("Markdown", "*.md")])
        if not path:
            return
        lines = [f"# KAKU Security Report — {self.session.active_profile_name}\n\n"
                 f"Generated: {datetime.now()}\n\n---\n"]
        for f in self.session.findings:
            lines.append(f"\n## [{f['severity']}] {f['title']}\n")
            lines.append(f"- **Module**: {f['module']}\n")
            lines.append(f"- **Time**: {f['ts']}\n")
            lines.append(f"- **Resource**: {f.get('resource', '—')}\n")
            lines.append(f"- **Detail**: {f['detail']}\n")
        with open(path, "w") as fp:
            fp.writelines(lines)

    def _export_findings_json(self):
        if not self.session.findings:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile=f"kaku_{self.session.active_profile_name}_findings.json",
            filetypes=[("JSON", "*.json")])
        if not path:
            return
        with open(path, "w") as fp:
            json.dump(self.session.findings, fp, indent=2, default=str)

    def _clear_findings(self):
        if messagebox.askyesno("Clear",
                                f"Clear all findings for profile '{self.session.active_profile_name}'?"):
            self.session.clear_findings()
            self._refresh_findings()

    # ════════════════════════════════════════════════════════════════════════
    # LOOT TAB
    # ════════════════════════════════════════════════════════════════════════
    def _build_loot_tab(self):
        tab = tk.Frame(self.content, bg=BG)
        tab.place(in_=self.content, x=0, y=0, relwidth=1, relheight=1)
        self._tabs["loot"] = tab

        page_header(tab, "LOOT CHEST", "— Collected data for active profile")
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 8))
        run_btn(btn_row, "↻  Refresh",     self._refresh_loot, ACCENT2).pack(side="left", padx=(0, 6))
        run_btn(btn_row, "💾  Export JSON", self._export_loot,  ACCENT).pack(side="left", padx=(0, 6))
        run_btn(btn_row, "🗑  Clear Loot",  self._clear_loot,   ACCENT3).pack(side="left")

        of, self._loot_out = output_box(body, height=30)
        of.pack(fill="both", expand=True)

    def _refresh_loot(self):
        clear_txt(self._loot_out)
        loot = self.session.loot
        if not loot:
            write(self._loot_out,
                  f"  No loot for profile '{self.session.active_profile_name}'. Run modules to collect data.\n",
                  "muted")
            return
        write(self._loot_out, f"  Profile: {self.session.active_profile_name}\n\n", "ok")
        for cat, items in loot.items():
            write(self._loot_out, f"  [{cat.upper()}]\n", "subhead")
            for k, v in items.items():
                write(self._loot_out, f"    {k}: ", "key")
                write(self._loot_out, f"{json.dumps(v, default=str)[:120]}\n", "data")
            write(self._loot_out, "\n", "data")

    def _export_loot(self):
        if not self.session.loot:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile=f"kaku_{self.session.active_profile_name}_loot.json",
            filetypes=[("JSON", "*.json")])
        if not path:
            return
        with open(path, "w") as fp:
            json.dump(self.session.loot, fp, indent=2, default=str)

    def _clear_loot(self):
        if messagebox.askyesno("Clear",
                                f"Clear all loot for profile '{self.session.active_profile_name}'?"):
            self.session.clear_loot()
            self._refresh_loot()

    # ════════════════════════════════════════════════════════════════════════
    # NOTES TAB
    # ════════════════════════════════════════════════════════════════════════
    def _build_notes_tab(self):
        tab = tk.Frame(self.content, bg=BG)
        tab.place(in_=self.content, x=0, y=0, relwidth=1, relheight=1)
        self._tabs["notes"] = tab

        page_header(tab, "NOTES", "— Per-profile notes  [Ctrl+N]")
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 8))
        run_btn(btn_row, "💾  Save Notes", self._save_notes, ACCENT).pack(side="left")

        self._notes_txt = tk.Text(
            body, bg=CARD, fg=TEXT, font=("Courier", 10),
            relief="flat", bd=0, wrap="word",
            insertbackground=ACCENT, selectbackground=BORDER,
            padx=12, pady=10,
        )
        self._notes_txt.pack(fill="both", expand=True)
        self._notes_txt.insert("1.0", self.session.data.get("notes", ""))

    def _save_notes(self):
        self.session.data["notes"] = self._notes_txt.get("1.0", "end-1c")
        self.session.save()
        messagebox.showinfo("Saved", f"Notes saved for profile '{self.session.active_profile_name}'.")


# ── SPLASH ────────────────────────────────────────────────────────────────────
class Splash(tk.Tk):
    ASCII = """\
██╗  ██╗ █████╗ ██╗  ██╗██╗   ██╗
██║ ██╔╝██╔══██╗██║ ██╔╝██║   ██║
█████╔╝ ███████║█████╔╝ ██║   ██║
██╔═██╗ ██╔══██║██╔═██╗ ██║   ██║
██║  ██╗██║  ██║██║  ██╗╚██████╔╝
╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝"""

    MSGS = ["Loading modules…", "Initialising AWS engine…", "Checking profiles…", "Ready."]

    def __init__(self):
        super().__init__()
        self.overrideredirect(True)
        w, h = 660, 360
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"{w}x{h}+{(sw - w) // 2}+{(sh - h) // 2}")
        self.configure(bg=BG)
        self.attributes("-topmost", True)

        tk.Frame(self, bg=ACCENT, height=3).pack(fill="x")
        tk.Label(self, text=self.ASCII, bg=BG, fg=ACCENT,
                 font=("Courier", 11, "bold"), justify="center").pack(pady=(24, 2))
        tk.Label(self, text="AWS Security Assessment Framework",
                 bg=BG, fg=MUTED, font=("Courier", 10)).pack()
        tk.Label(self, text="⚠   For authorised penetration testing only.",
                 bg=BG, fg=WARN, font=("Courier", 9)).pack(pady=(8, 0))

        bar_outer = tk.Frame(self, bg=BORDER, height=6)
        bar_outer.pack(fill="x", padx=60, pady=20)
        bar_outer.pack_propagate(False)
        self._bar = tk.Frame(bar_outer, bg=ACCENT, height=6, width=0)
        self._bar.place(x=0, y=0, relheight=1)

        self._msg = tk.Label(self, text="Initialising…", bg=BG, fg=MUTED, font=("Courier", 8))
        self._msg.pack()
        self._p = 0
        self._bar_width = 0
        self.update_idletasks()
        self._bar_width = bar_outer.winfo_width()
        self._tick()

    def _tick(self):
        self._p += 2
        px = int(self._p / 100 * max(self._bar_width, 1))
        self._bar.config(width=px)
        idx = min(int(self._p / 25), len(self.MSGS) - 1)
        self._msg.config(text=self.MSGS[idx])
        if self._p < 100:
            self.after(16, self._tick)
        else:
            self.after(300, self._launch)

    def _launch(self):
        self.destroy()
        app = KakuApp()
        app.mainloop()


if __name__ == "__main__":
    Splash().mainloop()
