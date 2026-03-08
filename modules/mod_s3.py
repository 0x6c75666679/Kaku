"""
KAKU Module — S3 AUDIT
Commands: list-buckets, get-bucket-acl, get-bucket-policy,
          get-bucket-encryption, get-bucket-versioning,
          get-bucket-logging, get-bucket-public-access-block,
          get-bucket-lifecycle
"""
import tkinter as tk
from tkinter import ttk, filedialog
import json
from core.aws_client import make_client, call, AWSClientError
from modules.base import run_async_fallback
from ui.theme import (BG, CARD, ACCENT, ACCENT2, ACCENT3, MUTED, WARN, CRITICAL, HIGH,
                      MONO_SM, BOLD,
                      page_header, output_box, write, clear_txt, run_btn, sep,
                      make_table, apply_ttk_style)


class S3Module(tk.Frame):
    NAME = "S3 AUDIT"
    ICON = "▸"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        self.run_async   = run_async_fn or run_async_fallback
        self._buckets    = []
        self._build()

    def _build(self):
        page_header(self, "▸  S3 AUDIT",
                    "— Buckets · Public Access · Encryption · Versioning · Logging · Policy")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 8))
        run_btn(btn_row, "▶  LIST & AUDIT ALL BUCKETS", self._run_all,  ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Deep Audit Selected",       self._deep_audit, ACCENT2).pack(side="left", padx=(0,6))
        run_btn(btn_row, "💾 Export JSON",              self._export,    MUTED, fg=BG).pack(side="right")

        # Filter row
        flt = tk.Frame(body, bg=BG)
        flt.pack(fill="x", pady=(0, 6))
        tk.Label(flt, text="Show:", bg=BG, fg=MUTED, font=MONO_SM).pack(side="left")
        self._filter_var = tk.StringVar(value="all")
        for val, lbl in [("all","All"), ("public","Public Only"), ("unenc","Unencrypted"), ("nolog","No Logging")]:
            tk.Radiobutton(flt, text=lbl, variable=self._filter_var, value=val,
                           bg=BG, fg=MUTED, selectcolor=BG, activebackground=BG,
                           font=MONO_SM,
                           command=self._apply_filter).pack(side="left", padx=6)

        nb = ttk.Notebook(body, style="K.TNotebook")

        # Overview table
        t_overview = tk.Frame(nb, bg=CARD)
        nb.add(t_overview, text="  OVERVIEW  ")
        cols = ["Bucket", "Region", "Public Block", "Encrypted", "Versioning", "Logging", "Policy", "Objects"]
        widths = [200, 110, 100, 85, 90, 75, 65, 70]
        of, self._tree = make_table(t_overview, cols, widths, 18)
        of.pack(fill="both", expand=True, padx=8, pady=8)
        self._tree.bind("<<TreeviewSelect>>", self._on_select)

        # Detail pane
        t_detail = tk.Frame(nb, bg=CARD)
        nb.add(t_detail, text="  BUCKET DETAIL  ")
        df, self._detail_out = output_box(t_detail, height=22)
        df.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._detail_out, "Select a bucket in the Overview tab to see full details.\n", "muted")

        # Raw policy tab
        t_policy = tk.Frame(nb, bg=CARD)
        nb.add(t_policy, text="  BUCKET POLICY  ")
        pf, self._policy_out = output_box(t_policy, height=22)
        pf.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._policy_out, "Select a bucket and click 'Deep Audit Selected' to view its policy.\n", "muted")

        nb.pack(fill="both", expand=True)
        self._summary_lbl = tk.Label(body, text="", bg=BG, fg=MUTED, font=("Courier", 8))
        self._summary_lbl.pack(anchor="w", pady=4)
        self._nb = nb

    # ── Runners ──────────────────────────────────────────────────────────────
    def _run_all(self):
        for item in self._tree.get_children():
            self._tree.delete(item)
        self._buckets = []
        self.log("S3: Auditing buckets...", "info")

        def work():
            s3 = make_client("s3", self.session)
            resp = call(s3, "list_buckets")
            buckets = resp.get("Buckets", [])
            infos = []
            for b in buckets:
                name = b["Name"]
                info = {"name": name, "created": str(b.get("CreationDate",""))[:10]}

                # Region
                try:
                    loc = call(s3, "get_bucket_location", Bucket=name)
                    info["region"] = loc.get("LocationConstraint") or "us-east-1"
                except AWSClientError:
                    info["region"] = "?"

                # Public access block
                try:
                    pab = call(s3, "get_public_access_block", Bucket=name)
                    cfg = pab["PublicAccessBlockConfiguration"]
                    info["block_public"] = all(cfg.get(k, False) for k in [
                        "BlockPublicAcls", "IgnorePublicAcls",
                        "BlockPublicPolicy", "RestrictPublicBuckets"])
                except AWSClientError:
                    info["block_public"] = False

                # ACL
                try:
                    acl = call(s3, "get_bucket_acl", Bucket=name)
                    info["public_acl"] = any(
                        g.get("URI", "").endswith(("AllUsers", "AuthenticatedUsers"))
                        for grant in acl.get("Grants", [])
                        for g in [grant.get("Grantee", {})])
                except AWSClientError:
                    info["public_acl"] = False

                # Encryption
                try:
                    enc = call(s3, "get_bucket_encryption", Bucket=name)
                    rules = enc["ServerSideEncryptionConfiguration"]["Rules"]
                    info["encrypted"] = True
                    info["enc_type"] = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
                except AWSClientError:
                    info["encrypted"] = False
                    info["enc_type"] = "NONE"

                # Versioning
                try:
                    ver = call(s3, "get_bucket_versioning", Bucket=name)
                    info["versioning"] = ver.get("Status", "Disabled")
                except AWSClientError:
                    info["versioning"] = "?"

                # Logging
                try:
                    log_resp = call(s3, "get_bucket_logging", Bucket=name)
                    info["logging"] = bool(log_resp.get("LoggingEnabled"))
                except AWSClientError:
                    info["logging"] = False

                # Bucket policy exists?
                try:
                    call(s3, "get_bucket_policy", Bucket=name)
                    info["has_policy"] = True
                except AWSClientError as e:
                    info["has_policy"] = "NoSuchBucketPolicy" not in str(e)

                # Object count (head only)
                info["objects"] = "?"

                infos.append(info)

            return infos

        def done(infos, err):
            if err:
                self.log(f"S3 list failed: {err}", "error")
                return
            self._buckets = infos
            for info in infos:
                self._add_row(info)
                if not info["block_public"] or info["public_acl"]:
                    self.add_finding("CRITICAL", "S3", f"Public S3 bucket: {info['name']}",
                        "Public access block disabled or public ACL detected.", info["name"])
                if not info["encrypted"]:
                    self.add_finding("HIGH", "S3", f"Unencrypted S3 bucket: {info['name']}",
                        "No server-side encryption configured.", info["name"])
                if not info["logging"]:
                    self.add_finding("LOW", "S3", f"S3 access logging disabled: {info['name']}",
                        "Enable S3 access logging for audit trails.", info["name"])

            pub = sum(1 for b in self._buckets if not b["block_public"] or b["public_acl"])
            uenc = sum(1 for b in self._buckets if not b["encrypted"])
            self._summary_lbl.config(
                text=f"  {len(self._buckets)} buckets  |  {pub} public  |  {uenc} unencrypted",
                fg=CRITICAL if pub else ACCENT)
            self.session.add_loot("s3", "buckets", [b["name"] for b in self._buckets])
            self.log(f"S3 audit complete: {len(self._buckets)} buckets, {pub} public.", "ok")

        self.run_async(work, done)

    def _add_row(self, info):
        pub   = not info["block_public"] or info["public_acl"]
        enc   = info.get("enc_type", "NONE")
        tag   = "public" if pub else ("warn" if enc == "NONE" else "")
        self._tree.insert("", "end", values=[
            info["name"], info["region"],
            "✗ OPEN" if not info["block_public"] else "✓ Blocked",
            enc, info["versioning"],
            "✓" if info["logging"] else "✗",
            "✓" if info["has_policy"] else "—",
            info["objects"]], tags=(tag,))

    def _apply_filter(self):
        f = self._filter_var.get()
        for item in self._tree.get_children():
            self._tree.delete(item)
        for info in self._buckets:
            if f == "public"  and (info["block_public"] and not info["public_acl"]):
                continue
            if f == "unenc"   and info["encrypted"]:
                continue
            if f == "nolog"   and info["logging"]:
                continue
            self._add_row(info)

    def _on_select(self, event):
        sel = self._tree.selection()
        if not sel:
            return
        vals = self._tree.item(sel[0])["values"]
        name = str(vals[0])
        info = next((b for b in self._buckets if b["name"] == name), None)
        if not info:
            return
        clear_txt(self._detail_out)
        write(self._detail_out, f"  Bucket      : {name}\n", "head")
        write(self._detail_out, f"  Region      : {info['region']}\n", "data")
        write(self._detail_out, f"  Created     : {info['created']}\n", "data")
        write(self._detail_out, f"  Encryption  : {info['enc_type']}\n",
              "ok" if info["encrypted"] else "critical")
        write(self._detail_out, f"  Versioning  : {info['versioning']}\n",
              "ok" if info["versioning"] == "Enabled" else "warn")
        write(self._detail_out, f"  Logging     : {'✓ Enabled' if info['logging'] else '✗ Disabled'}\n",
              "ok" if info["logging"] else "warn")
        write(self._detail_out, f"  Public Block: {'✓ Fully blocked' if info['block_public'] else '✗ NOT BLOCKED'}\n",
              "ok" if info["block_public"] else "critical")
        write(self._detail_out, f"  Public ACL  : {'✗ YES — public' if info['public_acl'] else '✓ Private'}\n",
              "critical" if info["public_acl"] else "ok")
        write(self._detail_out, f"  Has Policy  : {'✓' if info['has_policy'] else 'No'}\n", "data")

    def _deep_audit(self):
        sel = self._tree.selection()
        if not sel:
            return
        name = str(self._tree.item(sel[0])["values"][0])
        clear_txt(self._policy_out)
        write(self._policy_out, f"  Fetching bucket policy for: {name}\n\n", "subhead")

        def work():
            s3 = make_client("s3", self.session)
            return call(s3, "get_bucket_policy", Bucket=name)
        def done(resp, err):
            if err:
                write(self._policy_out, f"  {err}\n", "muted")
            else:
                raw = resp.get("Policy", "{}")
                try:
                    parsed = json.loads(raw)
                    pretty = json.dumps(parsed, indent=2)
                except Exception:
                    pretty = raw
                write(self._policy_out, pretty + "\n", "data")
                if '"Principal": "*"' in pretty or '"AWS": "*"' in pretty:
                    write(self._policy_out, "\n  ⚠  POLICY ALLOWS PUBLIC PRINCIPAL (*)\n", "critical")
                    self.add_finding("CRITICAL", "S3", f"S3 bucket policy allows public principal: {name}",
                        "Bucket policy has Principal: * — publicly accessible.", name)
                self.log(f"S3 policy fetched for {name}.", "ok")
            self._nb.select(2)

        self.run_async(work, done)

    def _export(self):
        if not self._buckets:
            return
        path = filedialog.asksaveasfilename(defaultextension=".json",
                                             filetypes=[("JSON", "*.json")])
        if path:
            with open(path, "w") as f:
                json.dump(self._buckets, f, indent=2, default=str)
            self.log(f"S3 data exported → {path}", "ok")
