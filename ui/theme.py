"""
KAKU — UI Theme & Shared Widget Helpers  (v2 — improved)
"""
import tkinter as tk
from tkinter import ttk

# ── Palette ───────────────────────────────────────────────────────────────────
BG       = "#080c12"
PANEL    = "#0c1420"
CARD     = "#0f1a26"
BORDER   = "#1a2d40"
DIM      = "#152030"
ACCENT   = "#00ff99"
ACCENT2  = "#29b6f6"
ACCENT3  = "#ff4466"
MUTED    = "#3d5a72"
WARN     = "#ffaa00"
TEXT     = "#b8cfe0"
WHITE    = "#e4f0ff"
CRITICAL = "#ff2244"
HIGH     = "#ff6a00"
MEDIUM   = "#ffd000"
LOW      = "#44dd88"
INFO     = "#44aaff"

SEV_COLOR = {
    "CRITICAL": CRITICAL,
    "HIGH":     HIGH,
    "MEDIUM":   MEDIUM,
    "LOW":      LOW,
    "INFO":     INFO,
}

# ── Fonts ─────────────────────────────────────────────────────────────────────
MONO     = ("Courier", 10)
MONO_SM  = ("Courier", 9)
MONO_LG  = ("Courier", 13, "bold")
MONO_XL  = ("Courier", 18, "bold")
BOLD     = ("Courier", 10, "bold")


# ── Style bootstrap ───────────────────────────────────────────────────────────
def apply_ttk_style():
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("K.Treeview",
                    background=CARD, foreground=TEXT,
                    fieldbackground=CARD, rowheight=26,
                    font=("Courier", 9), borderwidth=0)
    style.configure("K.Treeview.Heading",
                    background=DIM, foreground=ACCENT,
                    font=("Courier", 9, "bold"),
                    relief="flat", borderwidth=0)
    style.map("K.Treeview",
              background=[("selected", BORDER)],
              foreground=[("selected", WHITE)])
    style.configure("K.TNotebook", background=BG, borderwidth=0,
                    tabmargins=[0, 0, 0, 0])
    style.configure("K.TNotebook.Tab",
                    background=DIM, foreground=MUTED,
                    font=("Courier", 9, "bold"), padding=[14, 6],
                    borderwidth=0)
    style.map("K.TNotebook.Tab",
              background=[("selected", CARD)],
              foreground=[("selected", ACCENT)],
              expand=[("selected", [0, 0, 0, 0])])
    style.configure("Accent.TCombobox",
                    fieldbackground=DIM, background=DIM,
                    foreground=ACCENT2, arrowcolor=ACCENT2,
                    selectbackground=DIM, selectforeground=ACCENT2,
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER)
    style.map("Accent.TCombobox",
              fieldbackground=[("readonly", DIM)],
              foreground=[("readonly", ACCENT2)])


def fix_readonly_combobox(cb):
    """Linux fix: readonly ttk.Combobox often doesn't open dropdown on click.
    Bind Button-1 to trigger the dropdown."""
    cb.bind("<Button-1>", lambda e: cb.event_generate("<Down>"))


# ── Hover helper ──────────────────────────────────────────────────────────────
def _bind_hover(widget, bg_in, bg_out, fg_in=None, fg_out=None):
    def on_enter(_e):
        widget.config(bg=bg_in)
        if fg_in:
            widget.config(fg=fg_in)
    def on_leave(_e):
        widget.config(bg=bg_out)
        if fg_out:
            widget.config(fg=fg_out)
    widget.bind("<Enter>", on_enter)
    widget.bind("<Leave>", on_leave)


# ── Widget factories ──────────────────────────────────────────────────────────
def sep(parent, color=BORDER, vertical=False):
    if vertical:
        return tk.Frame(parent, bg=color, width=1)
    return tk.Frame(parent, bg=color, height=1)


def label(parent, text, size=10, bold=False, color=TEXT, **kw):
    font = ("Courier", size, "bold" if bold else "normal")
    return tk.Label(parent, text=text, bg=parent["bg"], fg=color, font=font, **kw)


def run_btn(parent, text, command, color=ACCENT, fg=BG, **kw):
    btn = tk.Button(
        parent, text=text, command=command,
        bg=color, fg=fg, font=BOLD,
        relief="flat", bd=0, cursor="hand2",
        activebackground=WHITE, activeforeground=BG,
        padx=14, pady=6, **kw
    )
    _bind_hover(btn, WHITE, color, BG, BG)
    return btn


def nav_btn(parent, text, command):
    btn = tk.Button(
        parent, text=text, command=command,
        anchor="w", bg=PANEL, fg=MUTED,
        font=MONO_SM, relief="flat", bd=0,
        cursor="hand2", padx=16, pady=8,
        activebackground=DIM, activeforeground=ACCENT,
    )
    _bind_hover(btn, DIM, PANEL, ACCENT2, MUTED)
    return btn


def output_box(parent, height=18):
    """Returns (frame, Text widget) with colour tags pre-configured."""
    frame = tk.Frame(parent, bg=CARD, relief="flat")
    txt = tk.Text(
        frame, bg=CARD, fg=TEXT, font=("Courier", 9),
        height=height, relief="flat", bd=0, wrap="word",
        insertbackground=ACCENT, selectbackground=DIM,
        state="disabled",
    )
    sb = tk.Scrollbar(frame, command=txt.yview, bg=PANEL, troughcolor=PANEL, width=10)
    txt.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    txt.pack(fill="both", expand=True, padx=10, pady=8)
    _tag(txt)
    return frame, txt


def _tag(txt):
    txt.tag_config("head",     foreground=ACCENT,   font=("Courier", 10, "bold"))
    txt.tag_config("subhead",  foreground=ACCENT2,  font=("Courier", 9, "bold"))
    txt.tag_config("ok",       foreground=ACCENT)
    txt.tag_config("warn",     foreground=WARN)
    txt.tag_config("critical", foreground=CRITICAL, font=("Courier", 9, "bold"))
    txt.tag_config("high",     foreground=HIGH)
    txt.tag_config("medium",   foreground=MEDIUM)
    txt.tag_config("low",      foreground=LOW)
    txt.tag_config("info",     foreground=INFO)
    txt.tag_config("muted",    foreground=MUTED)
    txt.tag_config("data",     foreground=TEXT)
    txt.tag_config("key",      foreground=ACCENT2)
    txt.tag_config("error",    foreground=CRITICAL, font=("Courier", 9, "bold"))
    txt.tag_config("ts",       foreground=MUTED)


def write(txt, text, tag="data"):
    txt.configure(state="normal")
    txt.insert("end", text, tag)
    txt.see("end")
    txt.configure(state="disabled")


def clear_txt(txt):
    txt.configure(state="normal")
    txt.delete("1.0", "end")
    txt.configure(state="disabled")


def make_table(parent, cols, widths, height=14):
    frame = tk.Frame(parent, bg=CARD)
    tree = ttk.Treeview(frame, columns=cols, show="headings",
                         style="K.Treeview", height=height)
    for col, w in zip(cols, widths):
        tree.heading(col, text=col, anchor="w")
        tree.column(col, width=w, anchor="w", minwidth=30)
    vsb = ttk.Scrollbar(frame, orient="vertical",   command=tree.yview)
    hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    tree.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    hsb.grid(row=1, column=0, sticky="ew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    for tag, color in [("critical", CRITICAL), ("high", HIGH),
                       ("medium", MEDIUM), ("low", LOW),
                       ("ok", ACCENT), ("warn", WARN), ("muted", MUTED),
                       ("public", CRITICAL), ("disabled", MUTED)]:
        tree.tag_configure(tag, foreground=color)
    return frame, tree


def page_header(parent, title, subtitle=""):
    hdr = tk.Frame(parent, bg=BG)
    hdr.pack(fill="x", padx=20, pady=(16, 4))
    # Coloured left accent bar
    tk.Frame(hdr, bg=ACCENT, width=4).pack(side="left", fill="y", padx=(0, 12))
    title_col = tk.Frame(hdr, bg=BG)
    title_col.pack(side="left")
    tk.Label(title_col, text=title, bg=BG, fg=ACCENT, font=MONO_XL).pack(anchor="w")
    if subtitle:
        tk.Label(title_col, text=subtitle, bg=BG, fg=MUTED, font=MONO_SM).pack(anchor="w")
    sep(parent, color=BORDER).pack(fill="x", padx=20, pady=(6, 10))
    return hdr


def stat_card(parent, title, init_val, accent=ACCENT):
    f = tk.Frame(parent, bg=CARD, padx=16, pady=14)
    tk.Frame(f, bg=accent, height=3).pack(fill="x")
    tk.Label(f, text=title, bg=CARD, fg=MUTED,
             font=("Courier", 8, "bold")).pack(anchor="w", pady=(6, 0))
    val = tk.Label(f, text=str(init_val), bg=CARD, fg=accent,
                   font=("Courier", 22, "bold"))
    val.pack(anchor="w")
    return f, val


def spinner_label(parent):
    """Animated loading indicator. Returns a label with .start() / .stop()."""
    frames = ["◐", "◓", "◑", "◒"]
    lbl = tk.Label(parent, text="", bg=parent["bg"], fg=ACCENT, font=BOLD)
    state = {"running": False, "i": 0}

    def _tick():
        if state["running"]:
            lbl.config(text=f" {frames[state['i'] % 4]}  Running…")
            state["i"] += 1
            parent.after(180, _tick)
        else:
            lbl.config(text="")

    def start():
        if not state["running"]:
            state["running"] = True
            state["i"] = 0
            _tick()

    def stop():
        state["running"] = False

    lbl.start = start
    lbl.stop  = stop
    return lbl
