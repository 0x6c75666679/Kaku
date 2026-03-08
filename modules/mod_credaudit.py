"""
KAKU Module — CREDENTIAL AUDIT
Commands: iam list-users, generate-credential-report,
          get-credential-report, list-mfa-devices,
          list-virtual-mfa-devices, list-access-keys
"""
import tkinter as tk
from tkinter import ttk
import csv, io, time
from core.aws_client import make_client, call, paginate, AWSClientError
from ui.theme import (BG, CARD, ACCENT, ACCENT2, ACCENT3, MUTED, WARN, CRITICAL, HIGH,
                      MONO_SM, BOLD,
                      page_header, output_box, write, clear_txt, run_btn, sep,
                      make_table, apply_ttk_style)


class CredAuditModule(tk.Frame):
    NAME = "CRED AUDIT"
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
        page_header(self, "◈  CREDENTIAL AUDIT",
                    "— MFA · Access Keys · Credential Report · Root Activity")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  FULL AUDIT",          self._run_all,            ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Credential Report",   self._run_cred_report,    ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  MFA Devices",         self._run_mfa,            ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Access Key Ages",     self._run_key_ages,       ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        # Summary
        t_sum = tk.Frame(nb, bg=CARD)
        nb.add(t_sum, text="  SUMMARY  ")
        sf, self._sum_out = output_box(t_sum, height=20)
        sf.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._sum_out, "Run 'Full Audit' to see the complete credential security posture.\n","muted")

        # Credential report
        t_rpt = tk.Frame(nb, bg=CARD)
        nb.add(t_rpt, text="  CREDENTIAL REPORT  ")
        rcols = ["User", "ARN", "MFA Active", "Pwd Used", "Key1 Active", "Key1 Last Used", "Key2 Active", "Key2 Last Used"]
        rw    = [140, 270, 80, 120, 90, 130, 90, 130]
        rf, self._cred_tree = make_table(t_rpt, rcols, rw, 18)
        rf.pack(fill="both", expand=True, padx=8, pady=8)

        # MFA devices
        t_mfa = tk.Frame(nb, bg=CARD)
        nb.add(t_mfa, text="  MFA DEVICES  ")
        mcols = ["User", "Serial Number", "Type", "Enabled Date"]
        mw    = [160, 340, 80, 150]
        mf, self._mfa_tree = make_table(t_mfa, mcols, mw, 18)
        mf.pack(fill="both", expand=True, padx=8, pady=8)

        # Key ages
        t_keys = tk.Frame(nb, bg=CARD)
        nb.add(t_keys, text="  KEY AGES  ")
        kcols = ["User", "Key ID", "Status", "Created", "Age (days)", "Risk"]
        kw    = [160, 200, 80, 150, 90, 120]
        kf, self._key_tree = make_table(t_keys, kcols, kw, 18)
        kf.pack(fill="both", expand=True, padx=8, pady=8)

        nb.pack(fill="both", expand=True)
        self._nb = nb

    # ── Runners ──────────────────────────────────────────────────────────────
    def _run_all(self):
        self._run_cred_report()
        self._run_mfa()
        self._run_key_ages()
        self._run_summary()

    def _run_summary(self):
        clear_txt(self._sum_out)
        write(self._sum_out, "╔══════════════════════════════════════╗\n","head")
        write(self._sum_out, "║    CREDENTIAL SECURITY POSTURE       ║\n","head")
        write(self._sum_out, "╚══════════════════════════════════════╝\n\n","head")
        try:
            iam  = make_client("iam", self.session)
            acct = call(iam, "get_account_summary")
            sm   = acct.get("SummaryMap",{})

            checks = [
                ("AccountMFAEnabled",  "Root account MFA enabled",       True,  "CRITICAL"),
                ("MFADevicesInUse",    "MFA devices in use (count)",      None,  None),
                ("Users",             "Total IAM users",                  None,  None),
                ("AccountSigningCertificatesPresent", "Signing certs",   False, "LOW"),
            ]

            for key, label, should_be, sev in checks:
                val = sm.get(key, "N/A")
                if should_be is not None:
                    ok = (bool(val) == should_be) if isinstance(should_be, bool) else True
                    icon  = "✓" if ok else "✗"
                    color = "ok" if ok else "critical"
                    write(self._sum_out, f"  {icon} {label:<40}: ", "key")
                    write(self._sum_out, f"{val}\n", color)
                    if not ok and sev:
                        self.add_finding(sev, "CRED AUDIT",
                            f"{label}: {val}", f"Expected: {should_be}", "AWS Account")
                else:
                    write(self._sum_out, f"  ℹ {label:<40}: ", "key")
                    write(self._sum_out, f"{val}\n", "data")

            # Password policy
            write(self._sum_out, "\n", "data")
            try:
                pp = call(iam, "get_account_password_policy")["PasswordPolicy"]
                min_len = pp.get("MinimumPasswordLength", 0)
                ok = min_len >= 14
                write(self._sum_out, f"  {'✓' if ok else '✗'} Password min length       : ", "key")
                write(self._sum_out, f"{min_len}\n", "ok" if ok else "warn")
                if not ok:
                    self.add_finding("MEDIUM","CRED AUDIT","Weak password min length",
                        f"Minimum password length is {min_len}, should be >= 14", "IAM")
                mfa_req = pp.get("HardExpiry", False)
                write(self._sum_out, f"  {'✓' if mfa_req else '✗'} Hard expiry              : ", "key")
                write(self._sum_out, f"{mfa_req}\n", "ok" if mfa_req else "muted")
            except AWSClientError:
                write(self._sum_out, "  ✗ No password policy configured!\n","critical")
                self.add_finding("HIGH","CRED AUDIT","No IAM account password policy",
                    "Account has no password complexity requirements.", "IAM")

            self.log("Credential audit summary complete.", "ok")

        except AWSClientError as e:
            write(self._sum_out, f"\n  ✗  {e}\n","error")
            self.log(f"Cred audit summary failed: {e}", "error")

    def _run_cred_report(self):
        try:
            iam = make_client("iam", self.session)
            # Generate the report (may take a moment)
            for _ in range(10):
                resp = call(iam, "generate_credential_report")
                if resp.get("State") == "COMPLETE":
                    break
                time.sleep(1.5)

            report = call(iam, "get_credential_report")
            content = report["Content"]
            if isinstance(content, bytes):
                content = content.decode("utf-8")

            reader = csv.DictReader(io.StringIO(content))
            for item in self._cred_tree.get_children():
                self._cred_tree.delete(item)

            for row in reader:
                user        = row.get("user","?")
                mfa         = row.get("mfa_active","false")
                pwd_used    = row.get("password_last_used","N/A")[:10]
                k1_act      = row.get("access_key_1_active","false")
                k1_used     = row.get("access_key_1_last_used_date","N/A")[:10]
                k2_act      = row.get("access_key_2_active","false")
                k2_used     = row.get("access_key_2_last_used_date","N/A")[:10]
                arn         = row.get("arn","?")

                no_mfa  = mfa.lower() == "false" and user != "<root_account>"
                tag     = "warn" if no_mfa else ""

                self._cred_tree.insert("","end", values=[
                    user, arn[:45], mfa, pwd_used,
                    k1_act, k1_used, k2_act, k2_used], tags=(tag,))

                if no_mfa:
                    self.add_finding("HIGH","CRED AUDIT",
                        f"IAM user without MFA: {user}",
                        "MFA is not enabled — account vulnerable to credential theft.", arn)
                if user == "<root_account>" and mfa.lower() == "false":
                    self.add_finding("CRITICAL","CRED AUDIT",
                        "Root account has NO MFA!",
                        "Root account MFA is disabled — critical vulnerability.", "root")

            self.log("Credential report generated and parsed.", "ok")
            self._nb.select(1)

        except AWSClientError as e:
            self.log(f"Credential report failed: {e}", "error")

    def _run_mfa(self):
        try:
            iam      = make_client("iam", self.session)
            users    = paginate(iam, "list_users", "Users")
            mfa_map  = {}
            virtual  = paginate(iam, "list_virtual_mfa_devices", "VirtualMFADevices")
            for v in virtual:
                u = v.get("User",{})
                if u:
                    mfa_map[u.get("UserName","?")] = ("Virtual", str(v.get("EnableDate",""))[:10])

            for item in self._mfa_tree.get_children():
                self._mfa_tree.delete(item)

            no_mfa_users = []
            for u in users:
                uname = u["UserName"]
                try:
                    devs = call(iam, "list_mfa_devices", UserName=uname)
                    for d in devs.get("MFADevices",[]):
                        dtype = "Virtual" if "mfa" in d.get("SerialNumber","").lower() else "Hardware"
                        self._mfa_tree.insert("","end", values=[
                            uname, d.get("SerialNumber","?"), dtype,
                            str(d.get("EnableDate",""))[:16]])
                    if not devs.get("MFADevices"):
                        no_mfa_users.append(uname)
                        self._mfa_tree.insert("","end", values=[
                            uname, "— NO MFA CONFIGURED —", "", ""], tags=("critical",))
                except AWSClientError:
                    pass

            if no_mfa_users:
                self.add_finding("HIGH","CRED AUDIT",
                    f"{len(no_mfa_users)} users without MFA",
                    f"Users: {', '.join(no_mfa_users[:10])}", "IAM")
            self.log(f"MFA: {len(no_mfa_users)} users without MFA.", "ok")
            self._nb.select(2)

        except AWSClientError as e:
            self.log(f"MFA check failed: {e}", "error")

    def _run_key_ages(self):
        try:
            iam   = make_client("iam", self.session)
            users = paginate(iam, "list_users", "Users")
            from datetime import datetime, timezone
            now   = datetime.now(timezone.utc)
            for item in self._key_tree.get_children():
                self._key_tree.delete(item)

            old_keys = 0
            for u in users:
                uname = u["UserName"]
                try:
                    resp = call(iam, "list_access_keys", UserName=uname)
                    for k in resp.get("AccessKeyMetadata",[]):
                        created = k.get("CreateDate")
                        if created:
                            age = (now - created).days
                            risk = "OK" if age < 90 else ("ROTATE" if age < 180 else "STALE")
                            tag  = "" if age < 90 else ("warn" if age < 180 else "critical")
                            self._key_tree.insert("","end", values=[
                                uname, k["AccessKeyId"],
                                k.get("Status","?"),
                                str(created)[:10], age, risk], tags=(tag,))
                            if age >= 90:
                                old_keys += 1
                except AWSClientError:
                    pass

            if old_keys:
                self.add_finding("MEDIUM","CRED AUDIT",
                    f"{old_keys} access keys older than 90 days",
                    "Old access keys should be rotated to limit exposure.", "IAM")
            self.log(f"Key ages: {old_keys} old keys found.", "ok")
            self._nb.select(3)

        except AWSClientError as e:
            self.log(f"Key ages failed: {e}", "error")
