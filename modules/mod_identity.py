"""
KAKU Module — IDENTITY
Commands: whoami, account-summary
"""
import tkinter as tk
from tkinter import ttk
from core.aws_client import make_client, call, AWSClientError
from ui.theme import (BG, CARD, BORDER, DIM, ACCENT, ACCENT2, MUTED, TEXT, WARN,
                      CRITICAL, MONO_SM, BOLD, MONO_XL,
                      page_header, output_box, write, clear_txt, run_btn, sep, stat_card)


class IdentityModule(tk.Frame):
    NAME = "IDENTITY"
    ICON = "◈"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        from modules.base import run_async_fallback
        self.run_async   = run_async_fn or run_async_fallback
        self._build()

    def _build(self):
        page_header(self, "◈  IDENTITY", "— STS / Account Summary")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 10))
        run_btn(btn_row, "▶  WHOAMI  (sts:GetCallerIdentity)",
                self._run_whoami, ACCENT).pack(side="left", padx=(0, 8))
        run_btn(btn_row, "▶  ACCOUNT SUMMARY  (iam:GetAccountSummary)",
                self._run_account_summary, ACCENT2).pack(side="left")

        # Stats row
        stats = tk.Frame(body, bg=BG)
        stats.pack(fill="x", pady=(0, 10))
        _, self._v_account  = stat_card(stats, "ACCOUNT ID",  "—", ACCENT)
        _.pack(side="left", fill="x", expand=True, padx=(0, 8))
        _, self._v_users    = stat_card(stats, "IAM USERS",   "—", ACCENT2)
        _.pack(side="left", fill="x", expand=True, padx=(0, 8))
        _, self._v_roles    = stat_card(stats, "IAM ROLES",   "—", ACCENT2)
        _.pack(side="left", fill="x", expand=True, padx=(0, 8))
        _, self._v_mfa      = stat_card(stats, "MFA DEVICES", "—", WARN)
        _.pack(side="left", fill="x", expand=True)

        out_frame, self._out = output_box(body, height=22)
        out_frame.pack(fill="both", expand=True)
        write(self._out, "Run WHOAMI to identify the current AWS principal.\n", "muted")

    # ── Commands ─────────────────────────────────────────────────────────────
    def _run_whoami(self):
        clear_txt(self._out)
        write(self._out, "╔══════════════════════════════════════╗\n", "head")
        write(self._out, "║     sts : GetCallerIdentity          ║\n", "head")
        write(self._out, "╚══════════════════════════════════════╝\n\n", "head")
        write(self._out, "  Running…\n", "muted")

        def work():
            client = make_client("sts", self.session)
            return call(client, "get_caller_identity")

        def done(resp, err):
            clear_txt(self._out)
            write(self._out, "╔══════════════════════════════════════╗\n", "head")
            write(self._out, "║     sts : GetCallerIdentity          ║\n", "head")
            write(self._out, "╚══════════════════════════════════════╝\n\n", "head")
            if err:
                write(self._out, f"\n  ✗  ERROR: {err}\n", "error")
                self.log(f"WhoAmI failed: {err}", "error")
                return
            acct, arn, uid = resp["Account"], resp["Arn"], resp["UserId"]
            write(self._out, "  Account ID  : ", "key");   write(self._out, f"{acct}\n")
            write(self._out, "  ARN         : ", "key");   write(self._out, f"{arn}\n")
            write(self._out, "  User ID     : ", "key");   write(self._out, f"{uid}\n\n")

            self.session.data["account_id"] = acct
            self.session.data["arn"]        = arn
            self.session.add_loot("identity", "whoami", {"account": acct, "arn": arn, "user_id": uid})
            self._v_account.config(text=acct)
            self.log(f"WhoAmI → {arn}", "ok")

            if ":root" in arn:
                self.add_finding("CRITICAL", "IDENTITY", "Running as ROOT account",
                                 "Root account credentials in use — immediately create IAM users.", arn)
                write(self._out, "  ⚠  ROOT ACCOUNT DETECTED — critical risk!\n", "critical")
            elif "admin" in arn.lower():
                self.add_finding("HIGH", "IDENTITY", "Admin-level ARN detected", f"ARN: {arn}", arn)
                write(self._out, "  ⚠  Admin-level identity.\n", "warn")
            else:
                write(self._out, "  ✓  Identity confirmed.\n", "ok")

        self.run_async(work, done)

    def _run_account_summary(self):
        clear_txt(self._out)
        write(self._out, "╔══════════════════════════════════════╗\n", "head")
        write(self._out, "║     iam : GetAccountSummary          ║\n", "head")
        write(self._out, "╚══════════════════════════════════════╝\n\n", "head")
        write(self._out, "  Running…\n", "muted")

        def work():
            client = make_client("iam", self.session)
            return call(client, "get_account_summary")

        def done(resp, err):
            clear_txt(self._out)
            write(self._out, "╔══════════════════════════════════════╗\n", "head")
            write(self._out, "║     iam : GetAccountSummary          ║\n", "head")
            write(self._out, "╚══════════════════════════════════════╝\n\n", "head")
            if err:
                write(self._out, f"\n  ✗  ERROR: {err}\n", "error")
                self.log(f"Account summary failed: {err}", "error")
                return
            sm = resp.get("SummaryMap", {})
            keys = [
                ("Users", "IAM Users"), ("Groups", "IAM Groups"), ("Roles", "IAM Roles"),
                ("Policies", "Customer Policies"), ("MFADevices", "MFA Devices"),
                ("MFADevicesInUse", "MFA Devices In Use"), ("AccountMFAEnabled", "Account MFA Enabled"),
                ("AccessKeysPerUserQuota", "Max Keys / User"),
                ("AttachedPoliciesPerUserQuota", "Max Policies / User"),
                ("GroupsPerUserQuota", "Max Groups / User"),
            ]
            for api_key, label in keys:
                val = sm.get(api_key, "N/A")
                color = "ok"
                if api_key == "AccountMFAEnabled" and val == 0:
                    color = "critical"
                    self.add_finding("CRITICAL", "IDENTITY", "Root account MFA is NOT enabled",
                                     "Enable MFA on the root account immediately.", "root")
                write(self._out, f"  {label:<36} : ", "key")
                write(self._out, f"{val}\n", color)

            self._v_users.config(text=str(sm.get("Users", "?")))
            self._v_roles.config(text=str(sm.get("Roles", "?")))
            self._v_mfa.config(text=str(sm.get("MFADevicesInUse", "?")))
            self.log("Account summary retrieved.", "ok")

        self.run_async(work, done)
