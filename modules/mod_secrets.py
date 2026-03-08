"""
KAKU Module — SECRETS
Commands: secretsmanager list-secrets, get-secret-value (safe peek),
          ssm describe-parameters, get-parameter
"""
import tkinter as tk
from tkinter import ttk
from core.aws_client import make_client, call, paginate, AWSClientError
from modules.base import run_async_fallback
from ui.theme import (BG, CARD, ACCENT, ACCENT2, ACCENT3, MUTED, WARN,
                      MONO_SM, BOLD,
                      page_header, output_box, write, clear_txt, run_btn, sep,
                      make_table, apply_ttk_style)


class SecretsModule(tk.Frame):
    NAME = "SECRETS"
    ICON = "▸"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        self.run_async   = run_async_fn or run_async_fallback
        self._build()

    def _build(self):
        page_header(self, "▸  SECRETS",
                    "— Secrets Manager · SSM Parameter Store")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 8))
        run_btn(btn_row, "▶  LIST SECRETS",        self._run_secrets,    ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "▶  LIST SSM PARAMS",     self._run_ssm,        ACCENT2).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Peek Selected Secret", self._peek_secret,    ACCENT3).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Peek Selected SSM",    self._peek_ssm_param, ACCENT3).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        # Secrets Manager
        t_sm = tk.Frame(nb, bg=CARD)
        nb.add(t_sm, text="  SECRETS MANAGER  ")
        smcols = ["Name", "ARN", "Rotation", "Last Changed", "Last Accessed", "Deleted"]
        smw    = [220, 300, 75, 140, 140, 65]
        sf, self._sm_tree = make_table(t_sm, smcols, smw, 14)
        sf.pack(fill="both", expand=True, padx=8, pady=8)

        # SSM Parameters
        t_ssm = tk.Frame(nb, bg=CARD)
        nb.add(t_ssm, text="  SSM PARAMETERS  ")
        ssmcols = ["Name", "Type", "Tier", "Version", "Last Modified"]
        ssmw    = [260, 120, 80, 70, 160]
        ssf, self._ssm_tree = make_table(t_ssm, ssmcols, ssmw, 14)
        ssf.pack(fill="both", expand=True, padx=8, pady=8)

        # Value peek
        t_peek = tk.Frame(nb, bg=CARD)
        nb.add(t_peek, text="  VALUE PEEK  ")
        pf, self._peek_out = output_box(t_peek, height=20)
        pf.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._peek_out, "Select a secret or parameter and click 'Peek' to retrieve its value.\n", "muted")
        write(self._peek_out, "⚠  Only use on resources you are authorised to access.\n", "warn")

        nb.pack(fill="both", expand=True)
        self._nb = nb

    # ── Runners ──────────────────────────────────────────────────────────────
    def _run_secrets(self):
        def work():
            sm = make_client("secretsmanager", self.session)
            return paginate(sm, "list_secrets", "SecretList")
        def done(secs, err):
            if err:
                self.log(f"Secrets list failed: {err}", "error")
                return
            for item in self._sm_tree.get_children():
                self._sm_tree.delete(item)
            no_rotation = []
            for s in secs:
                rot = s.get("RotationEnabled", False)
                deleted = bool(s.get("DeletedDate"))
                tag  = "warn" if not rot else ""
                tag  = "muted" if deleted else tag
                self._sm_tree.insert("", "end", values=[
                    s.get("Name","—"), s.get("ARN","—")[:50],
                    "✓" if rot else "✗ NO",
                    str(s.get("LastChangedDate",""))[:16],
                    str(s.get("LastAccessedDate",""))[:16],
                    "YES" if deleted else "no"], tags=(tag,))
                if not rot and not deleted:
                    no_rotation.append(s.get("Name"))
                self.session.add_loot("secrets", s.get("Name","?"), s.get("ARN","?"))
            if no_rotation:
                self.add_finding("MEDIUM", "SECRETS",
                    f"{len(no_rotation)} secrets without automatic rotation",
                    f"Secrets without rotation: {', '.join(no_rotation[:5])}",
                    "SecretsManager")
            self.log(f"Secrets: {len(secs)} secrets, {len(no_rotation)} without rotation.", "ok")
        self.run_async(work, done)

    def _run_ssm(self):
        def work():
            ssm = make_client("ssm", self.session)
            return paginate(ssm, "describe_parameters", "Parameters")
        def done(params, err):
            if err:
                self.log(f"SSM list failed: {err}", "error")
                return
            for item in self._ssm_tree.get_children():
                self._ssm_tree.delete(item)
            for p in params:
                ptype = p.get("Type","?")
                tag   = "" if ptype == "SecureString" else "warn"
                self._ssm_tree.insert("", "end", values=[
                    p.get("Name","—"), ptype,
                    p.get("Tier","Standard"),
                    p.get("Version","?"),
                    str(p.get("LastModifiedDate",""))[:16]], tags=(tag,))
                if ptype != "SecureString":
                    self.add_finding("LOW", "SECRETS",
                        f"SSM parameter not encrypted: {p.get('Name')}",
                        "Parameter is not a SecureString — value stored in plaintext.",
                        p.get("Name","?"))
            self.log(f"SSM: {len(params)} parameters.", "ok")
        self.run_async(work, done)

    def _peek_secret(self):
        sel = self._sm_tree.selection()
        if not sel:
            return
        name = str(self._sm_tree.item(sel[0])["values"][0])
        clear_txt(self._peek_out)
        write(self._peek_out, f"  Retrieving secret: {name}\n\n", "subhead")

        def work():
            sm = make_client("secretsmanager", self.session)
            return call(sm, "get_secret_value", SecretId=name)
        def done(resp, err):
            if err:
                write(self._peek_out, f"\n  ✗  {err}\n", "error")
                self.log(f"Secret peek failed: {err}", "error")
                self._nb.select(2)
                return
            val = resp.get("SecretString") or "(binary)"
            write(self._peek_out, "  ┌─ SECRET VALUE ─────────────────────┐\n", "head")
            write(self._peek_out, f"  {val}\n", "critical")
            write(self._peek_out, "  └────────────────────────────────────┘\n", "head")
            self.session.add_loot("secrets_values", name, val[:200])
            self.add_finding("INFO", "SECRETS", f"Secret value retrieved: {name}",
                "Successfully retrieved secret value.", name)
            self.log(f"Secret value retrieved: {name}", "warn")
            self._nb.select(2)

        self.run_async(work, done)

    def _peek_ssm_param(self):
        sel = self._ssm_tree.selection()
        if not sel:
            return
        name = str(self._ssm_tree.item(sel[0])["values"][0])
        clear_txt(self._peek_out)
        write(self._peek_out, f"  Retrieving SSM parameter: {name}\n\n", "subhead")

        def work():
            ssm = make_client("ssm", self.session)
            return call(ssm, "get_parameter", Name=name, WithDecryption=True)
        def done(resp, err):
            if err:
                write(self._peek_out, f"\n  ✗  {err}\n", "error")
                self.log(f"SSM peek failed: {err}", "error")
            else:
                val = resp.get("Parameter", {}).get("Value", "—")
                write(self._peek_out, "  ┌─ PARAMETER VALUE ──────────────────┐\n", "head")
                write(self._peek_out, f"  {val}\n", "critical")
                write(self._peek_out, "  └────────────────────────────────────┘\n", "head")
                self.session.add_loot("ssm_values", name, val[:200])
                self.log(f"SSM parameter retrieved: {name}", "warn")
            self._nb.select(2)

        self.run_async(work, done)
