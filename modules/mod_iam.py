"""
KAKU Module — IAM ENUMERATION
Commands: list-users, list-roles, list-groups, list-policies,
          get-password-policy, list-access-keys, list-attached-user-policies,
          get-account-authorization-details
"""
import tkinter as tk
from tkinter import ttk, filedialog
import json
from core.aws_client import make_client, call, paginate, AWSClientError
from modules.base import run_async_fallback
from ui.theme import (BG, CARD, BORDER, DIM, ACCENT, ACCENT2, ACCENT3, MUTED, WARN,
                      CRITICAL, HIGH, MONO_SM, BOLD,
                      page_header, output_box, write, clear_txt, run_btn, sep,
                      make_table, apply_ttk_style)


class IAMModule(tk.Frame):
    NAME = "IAM ENUM"
    ICON = "▸"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        self.run_async   = run_async_fn or run_async_fallback
        self._data       = {}
        self._build()

    def _build(self):
        page_header(self, "▸  IAM ENUMERATION", "— Users · Roles · Groups · Policies · Keys · Password Policy")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        # Button bar
        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 10))
        run_btn(btn_row, "▶  ENUMERATE ALL",      self._run_all,             ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Users",               self._run_users,           ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Roles",               self._run_roles,           ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Groups",              self._run_groups,          ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Policies",            self._run_policies,        ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Password Policy",     self._run_password_policy, WARN).pack(side="left",   padx=(0,4))
        run_btn(btn_row, "💾 Export",             self._export,              MUTED, fg=BG).pack(side="right")

        nb = ttk.Notebook(body, style="K.TNotebook")

        # --- Users tab ---
        t_users = tk.Frame(nb, bg=CARD)
        nb.add(t_users, text="  USERS  ")
        ucols = ["Username", "User ID", "ARN", "Created", "Pwd Last Used", "Tags"]
        uwidths = [130, 150, 300, 120, 130, 150]
        uf, self._users_tree = make_table(t_users, ucols, uwidths, 15)
        uf.pack(fill="both", expand=True, padx=8, pady=8)

        # --- Access Keys sub-tab ---
        t_keys = tk.Frame(nb, bg=CARD)
        nb.add(t_keys, text="  ACCESS KEYS  ")
        kcols = ["Username", "Key ID", "Status", "Created"]
        kwidths = [150, 200, 80, 150]
        kf, self._keys_tree = make_table(t_keys, kcols, kwidths, 15)
        kf.pack(fill="both", expand=True, padx=8, pady=8)

        # --- Roles tab ---
        t_roles = tk.Frame(nb, bg=CARD)
        nb.add(t_roles, text="  ROLES  ")
        rcols = ["Role Name", "Role ID", "ARN", "Created", "Max Session"]
        rwidths = [180, 150, 310, 120, 100]
        rf, self._roles_tree = make_table(t_roles, rcols, rwidths, 15)
        rf.pack(fill="both", expand=True, padx=8, pady=8)

        # --- Groups tab ---
        t_groups = tk.Frame(nb, bg=CARD)
        nb.add(t_groups, text="  GROUPS  ")
        gcols = ["Group Name", "Group ID", "ARN", "Created"]
        gwidths = [180, 150, 310, 150]
        gf, self._groups_tree = make_table(t_groups, gcols, gwidths, 15)
        gf.pack(fill="both", expand=True, padx=8, pady=8)

        # --- Policies tab ---
        t_policies = tk.Frame(nb, bg=CARD)
        nb.add(t_policies, text="  CUSTOM POLICIES  ")
        pcols = ["Policy Name", "ARN", "Attachments", "Created"]
        pwidths = [200, 340, 100, 130]
        pf, self._policies_tree = make_table(t_policies, pcols, pwidths, 15)
        pf.pack(fill="both", expand=True, padx=8, pady=8)

        # --- Password Policy tab ---
        t_pwd = tk.Frame(nb, bg=CARD)
        nb.add(t_pwd, text="  PASSWORD POLICY  ")
        pwd_out_frame, self._pwd_out = output_box(t_pwd, height=18)
        pwd_out_frame.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._pwd_out, "Run 'Password Policy' to check account password requirements.\n", "muted")

        nb.pack(fill="both", expand=True)

        self._summary = tk.Label(body, text="", bg=BG, fg=MUTED, font=("Courier", 8))
        self._summary.pack(anchor="w", pady=4)

    # ── Runners ──────────────────────────────────────────────────────────────
    def _run_all(self):
        self._run_users()
        self._run_roles()
        self._run_groups()
        self._run_policies()
        self._run_password_policy()

    def _run_users(self):
        def work():
            iam = make_client("iam", self.session)
            users = paginate(iam, "list_users", "Users")
            rows, key_rows = [], []
            for u in users:
                tags = ", ".join(f"{t['Key']}={t['Value']}" for t in u.get("Tags", []))
                pwd = str(u.get("PasswordLastUsed", "Never"))[:10]
                rows.append((u["UserName"], u["UserId"], u["Arn"], str(u["CreateDate"])[:10], pwd, tags[:40]))
                try:
                    keys_resp = call(iam, "list_access_keys", UserName=u["UserName"])
                    for k in keys_resp.get("AccessKeyMetadata", []):
                        key_rows.append((u["UserName"], k["AccessKeyId"], k["Status"], str(k["CreateDate"])[:16], k["Status"] == "Active"))
                except AWSClientError:
                    pass
            return (users, rows, key_rows)

        def done(result, err):
            if err:
                self.log(f"IAM users failed: {err}", "error")
                return
            users, rows, key_rows = result
            self._data["users"] = users
            for item in self._users_tree.get_children():
                self._users_tree.delete(item)
            for item in self._keys_tree.get_children():
                self._keys_tree.delete(item)
            for r in rows:
                self._users_tree.insert("", "end", values=list(r))
            for un, kid, st, cd, active in key_rows:
                tag = "ok" if active else "muted"
                self._keys_tree.insert("", "end", values=[un, kid, st, cd], tags=(tag,))
                if active:
                    self.session.add_loot("iam", f"key_{un}", kid)
            self.session.add_loot("iam", "user_count", len(users))
            self.log(f"IAM: {len(users)} users enumerated.", "ok")
            self._update_summary()
            if len(users) > 20:
                self.add_finding("MEDIUM", "IAM", f"Large number of IAM users ({len(users)})",
                    "Review for unused/stale accounts and apply least privilege.", "IAM")

        self.run_async(work, done)

    def _run_roles(self):
        def work():
            iam = make_client("iam", self.session)
            return paginate(iam, "list_roles", "Roles")
        def done(roles, err):
            if err:
                self.log(f"IAM roles failed: {err}", "error")
                return
            self._data["roles"] = roles
            for item in self._roles_tree.get_children():
                self._roles_tree.delete(item)
            for r in roles:
                self._roles_tree.insert("", "end", values=[r["RoleName"], r["RoleId"], r["Arn"],
                    str(r["CreateDate"])[:10], r.get("MaxSessionDuration", 3600)])
            self.log(f"IAM: {len(roles)} roles.", "ok")
            self._update_summary()
        self.run_async(work, done)

    def _run_groups(self):
        def work():
            iam = make_client("iam", self.session)
            return paginate(iam, "list_groups", "Groups")
        def done(groups, err):
            if err:
                self.log(f"IAM groups failed: {err}", "error")
                return
            self._data["groups"] = groups
            for item in self._groups_tree.get_children():
                self._groups_tree.delete(item)
            for g in groups:
                self._groups_tree.insert("", "end", values=[g["GroupName"], g["GroupId"], g["Arn"], str(g["CreateDate"])[:10]])
            self.log(f"IAM: {len(groups)} groups.", "ok")
            self._update_summary()
        self.run_async(work, done)

    def _run_policies(self):
        def work():
            iam = make_client("iam", self.session)
            return paginate(iam, "list_policies", "Policies", Scope="Local")
        def done(policies, err):
            if err:
                self.log(f"IAM policies failed: {err}", "error")
                return
            self._data["policies"] = policies
            for item in self._policies_tree.get_children():
                self._policies_tree.delete(item)
            for p in policies:
                self._policies_tree.insert("", "end", values=[p["PolicyName"], p["Arn"], p.get("AttachmentCount", 0), str(p["CreateDate"])[:10]])
            self.log(f"IAM: {len(policies)} custom policies.", "ok")
        self.run_async(work, done)

    def _run_password_policy(self):
        clear_txt(self._pwd_out)
        write(self._pwd_out, "╔══════════════════════════════════════╗\n", "head")
        write(self._pwd_out, "║     iam : GetAccountPasswordPolicy   ║\n", "head")
        write(self._pwd_out, "╚══════════════════════════════════════╝\n\n  Running…\n", "head")

        def work():
            iam = make_client("iam", self.session)
            return call(iam, "get_account_password_policy")
        def done(resp, err):
            clear_txt(self._pwd_out)
            write(self._pwd_out, "╔══════════════════════════════════════╗\n", "head")
            write(self._pwd_out, "║     iam : GetAccountPasswordPolicy   ║\n", "head")
            write(self._pwd_out, "╚══════════════════════════════════════╝\n\n", "head")
            if err:
                if "NoSuchEntity" in str(err):
                    write(self._pwd_out, "  ✗  NO PASSWORD POLICY CONFIGURED!\n\n", "critical")
                    write(self._pwd_out, "  This account has no IAM account password policy.\n", "warn")
                    write(self._pwd_out, "  All IAM users can set any password.\n", "warn")
                    self.add_finding("HIGH", "IAM", "No IAM account password policy",
                        "Configure a strong password policy for all IAM users.", "IAM")
                    self.log("No password policy configured — FINDING added.", "warn")
                else:
                    write(self._pwd_out, f"\n  ✗  ERROR: {err}\n", "error")
                    self.log(f"Password policy failed: {err}", "error")
                return
            pp = resp["PasswordPolicy"]
            checks = [
                ("MinimumPasswordLength", "Min length", lambda v: v >= 14, "MEDIUM", "Password length < 14 chars"),
                ("RequireSymbols", "Require symbols", lambda v: v, "MEDIUM", "Symbols not required in passwords"),
                ("RequireNumbers", "Require numbers", lambda v: v, "LOW", "Numbers not required in passwords"),
                ("RequireUppercaseCharacters", "Require uppercase", lambda v: v, "LOW", "Uppercase not required"),
                ("RequireLowercaseCharacters", "Require lowercase", lambda v: v, "LOW", "Lowercase not required"),
                ("AllowUsersToChangePassword", "User can change pwd", lambda v: v, "INFO", ""),
                ("MaxPasswordAge", "Max age (days)", lambda v: v <= 90, "MEDIUM", "Passwords don't expire within 90 days"),
                ("PasswordReusePrevention", "Prevent reuse (count)", lambda v: v >= 5, "LOW", "Password reuse prevention < 5"),
                ("HardExpiry", "Hard expiry", lambda v: v, "LOW", "Hard expiry not set"),
            ]
            for key, label, good_fn, sev, bad_msg in checks:
                val = pp.get(key, "N/A")
                try:
                    is_good = good_fn(val) if val != "N/A" else False
                except Exception:
                    is_good = False
                icon, color = ("✓", "ok") if is_good else ("✗", "warn")
                write(self._pwd_out, f"  {icon} {label:<36}: ", "key")
                write(self._pwd_out, f"{val}\n", color)
                if not is_good and bad_msg:
                    self.add_finding(sev, "IAM", f"Weak password policy: {label}", bad_msg, "IAM Password Policy")
            self.log("Password policy retrieved.", "ok")
        self.run_async(work, done)

    def _update_summary(self):
        users   = len(self._data.get("users",   []))
        roles   = len(self._data.get("roles",   []))
        groups  = len(self._data.get("groups",  []))
        policies= len(self._data.get("policies",[]))
        self._summary.config(
            text=f"  Users: {users}   Roles: {roles}   Groups: {groups}   Custom Policies: {policies}")

    def _export(self):
        if not self._data:
            return
        path = filedialog.asksaveasfilename(defaultextension=".json",
                                             filetypes=[("JSON", "*.json")])
        if path:
            with open(path, "w") as f:
                json.dump(self._data, f, indent=2, default=str)
            self.log(f"IAM data exported → {path}", "ok")
