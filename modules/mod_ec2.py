"""
KAKU Module — EC2 ENUMERATION
Commands: describe-instances, describe-security-groups, describe-vpcs,
          describe-snapshots, describe-images, describe-key-pairs,
          describe-elastic-addresses
"""
import tkinter as tk
from tkinter import ttk
import json
from core.aws_client import make_client, call, paginate, AWSClientError
from modules.base import run_async_fallback
from ui.theme import (BG, CARD, ACCENT, ACCENT2, MUTED, WARN, CRITICAL,
                      MONO_SM, BOLD,
                      page_header, output_box, write, clear_txt, run_btn, sep,
                      make_table, apply_ttk_style)


class EC2Module(tk.Frame):
    NAME = "EC2 ENUM"
    ICON = "▸"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        self.run_async   = run_async_fn or run_async_fallback
        self._build()

    def _build(self):
        page_header(self, "▸  EC2 ENUMERATION",
                    "— Instances · Security Groups · Key Pairs · Snapshots · Elastic IPs")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 8))
        run_btn(btn_row, "▶  ALL",          self._run_all,       ACCENT).pack(side="left", padx=(0,5))
        run_btn(btn_row, "  Instances",    self._run_instances,  ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Sec Groups",   self._run_sgs,        ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Key Pairs",    self._run_keys,       ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Snapshots",    self._run_snapshots,  ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Elastic IPs",  self._run_eips,       ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  AMIs (owned)", self._run_amis,       ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        # Instances
        t_inst = tk.Frame(nb, bg=CARD)
        nb.add(t_inst, text="  INSTANCES  ")
        icols = ["ID", "Type", "State", "Public IP", "Private IP", "Name", "AMI", "IAM Profile", "Launch"]
        iw    = [150, 100, 80, 120, 120, 150, 140, 160, 120]
        if_, self._inst_tree = make_table(t_inst, icols, iw, 14)
        if_.pack(fill="both", expand=True, padx=8, pady=8)

        # Security groups
        t_sg = tk.Frame(nb, bg=CARD)
        nb.add(t_sg, text="  SECURITY GROUPS  ")
        sgcols = ["Group ID", "Name", "VPC", "World-Open Ingress Ports", "Description"]
        sgw    = [120, 190, 110, 220, 250]
        sf, self._sg_tree = make_table(t_sg, sgcols, sgw, 14)
        sf.pack(fill="both", expand=True, padx=8, pady=8)

        # Key pairs
        t_kp = tk.Frame(nb, bg=CARD)
        nb.add(t_kp, text="  KEY PAIRS  ")
        kpcols = ["Name", "Key ID", "Fingerprint", "Created"]
        kpw    = [180, 200, 280, 140]
        kf, self._kp_tree = make_table(t_kp, kpcols, kpw, 14)
        kf.pack(fill="both", expand=True, padx=8, pady=8)

        # Snapshots
        t_snap = tk.Frame(nb, bg=CARD)
        nb.add(t_snap, text="  SNAPSHOTS  ")
        scols = ["Snapshot ID", "Volume ID", "State", "Size (GB)", "Public", "Description", "Started"]
        sw    = [140, 130, 80, 80, 60, 200, 140]
        snap_f, self._snap_tree = make_table(t_snap, scols, sw, 14)
        snap_f.pack(fill="both", expand=True, padx=8, pady=8)

        # Elastic IPs
        t_eip = tk.Frame(nb, bg=CARD)
        nb.add(t_eip, text="  ELASTIC IPs  ")
        ecols = ["Allocation ID", "Public IP", "Private IP", "Instance ID", "Domain", "Associated"]
        ew    = [160, 120, 120, 140, 80, 80]
        ef, self._eip_tree = make_table(t_eip, ecols, ew, 14)
        ef.pack(fill="both", expand=True, padx=8, pady=8)

        # AMIs
        t_ami = tk.Frame(nb, bg=CARD)
        nb.add(t_ami, text="  OWNED AMIs  ")
        amicols = ["Image ID", "Name", "Public", "State", "Created", "Description"]
        amiw    = [140, 220, 65, 80, 130, 250]
        af, self._ami_tree = make_table(t_ami, amicols, amiw, 14)
        af.pack(fill="both", expand=True, padx=8, pady=8)

        nb.pack(fill="both", expand=True)
        self._summary = tk.Label(body, text="", bg=BG, fg=MUTED, font=("Courier", 8))
        self._summary.pack(anchor="w", pady=4)

    def _run_all(self):
        self._run_instances()
        self._run_sgs()
        self._run_keys()
        self._run_snapshots()
        self._run_eips()

    # ── Instances ────────────────────────────────────────────────────────────
    def _run_instances(self):
        def work():
            ec2 = make_client("ec2", self.session)
            return call(ec2, "describe_instances")
        def done(resp, err):
            if err:
                self.log(f"EC2 instances failed: {err}", "error")
                return
            for item in self._inst_tree.get_children():
                self._inst_tree.delete(item)
            count = 0
            for res in resp.get("Reservations", []):
                for i in res.get("Instances", []):
                    count += 1
                    state = i["State"]["Name"]
                    name = next((t["Value"] for t in (i.get("Tags") or []) if t["Key"] == "Name"), "—")
                    iam = (i.get("IamInstanceProfile") or {}).get("Arn", "—")
                    iam = iam.split("/")[-1] if iam != "—" else "—"
                    pub = i.get("PublicIpAddress", "—")
                    tag = "ok" if state == "running" else "muted"
                    self._inst_tree.insert("", "end", values=[i["InstanceId"], i["InstanceType"], state,
                        pub, i.get("PrivateIpAddress", "—"), name, i.get("ImageId", "—"), iam,
                        str(i.get("LaunchTime", ""))[:16]], tags=(tag,))
                    if pub != "—" and iam != "—":
                        self.session.add_loot("ec2", i["InstanceId"], {"ip": pub, "role": iam})
            self.log(f"EC2: {count} instances.", "ok")
            self._summary.config(text=f"  {count} instances")
        self.run_async(work, done)

    # ── Security Groups ───────────────────────────────────────────────────────
    def _run_sgs(self):
        def work():
            ec2 = make_client("ec2", self.session)
            return paginate(ec2, "describe_security_groups", "SecurityGroups")
        def done(sgs, err):
            if err:
                self.log(f"EC2 SGs failed: {err}", "error")
                return
            for item in self._sg_tree.get_children():
                self._sg_tree.delete(item)
            for sg in sgs:
                open_ports = []
                for perm in sg.get("IpPermissions", []):
                    for rng in perm.get("IpRanges", []):
                        if rng.get("CidrIp") == "0.0.0.0/0":
                            fp = perm.get("FromPort", "*")
                            tp = perm.get("ToPort",   "*")
                            port_str = f"{fp}" if fp == tp else f"{fp}-{tp}"
                            open_ports.append(port_str)
                    for rng in perm.get("Ipv6Ranges", []):
                        if rng.get("CidrIpv6") == "::/0":
                            fp = perm.get("FromPort", "*")
                            open_ports.append(f"{fp}(v6)")
                any_open = bool(open_ports)
                tag = "public" if any_open else ""
                self._sg_tree.insert("", "end", values=[
                    sg["GroupId"], sg.get("GroupName","—"),
                    sg.get("VpcId", "—"),
                    ", ".join(set(open_ports)) or "—",
                    sg.get("Description", "")[:60]], tags=(tag,))
                if any_open:
                    self.add_finding("HIGH", "EC2",
                        f"Security group open to world: {sg.get('GroupName')}",
                        f"Ports open to 0.0.0.0/0: {', '.join(set(open_ports))}",
                        sg["GroupId"])
            self.log(f"EC2: {len(sgs)} security groups.", "ok")
        self.run_async(work, done)

    # ── Key Pairs ─────────────────────────────────────────────────────────────
    def _run_keys(self):
        def work():
            ec2 = make_client("ec2", self.session)
            return call(ec2, "describe_key_pairs", IncludePublicKey=False)
        def done(resp, err):
            if err:
                self.log(f"EC2 key pairs failed: {err}", "error")
                return
            for item in self._kp_tree.get_children():
                self._kp_tree.delete(item)
            keys = resp.get("KeyPairs", [])
            for kp in keys:
                self._kp_tree.insert("", "end", values=[kp.get("KeyName", "—"), kp.get("KeyPairId", "—"),
                    kp.get("KeyFingerprint", "—")[:50], str(kp.get("CreateTime", ""))[:16]])
            self.session.add_loot("ec2", "key_pairs", [k.get("KeyName") for k in keys])
            self.log(f"EC2: {len(keys)} key pairs.", "ok")
        self.run_async(work, done)

    # ── Snapshots ─────────────────────────────────────────────────────────────
    def _run_snapshots(self):
        def work():
            ec2 = make_client("ec2", self.session)
            acct = self.session.data.get("account_id", "self")
            return paginate(ec2, "describe_snapshots", "Snapshots", OwnerIds=[acct or "self"])
        def done(snaps, err):
            if err:
                self.log(f"EC2 snapshots failed: {err}", "error")
                return
            for item in self._snap_tree.get_children():
                self._snap_tree.delete(item)
            for s in snaps:
                pub = s.get("Public", False)
                tag = "public" if pub else ""
                self._snap_tree.insert("", "end", values=[s["SnapshotId"], s.get("VolumeId","—"),
                    s["State"], s.get("VolumeSize","?"), "⚠ YES" if pub else "no",
                    s.get("Description","")[:40], str(s.get("StartTime",""))[:16]], tags=(tag,))
                if pub:
                    self.add_finding("CRITICAL", "EC2", f"Public EBS snapshot: {s['SnapshotId']}",
                        "Snapshot is publicly accessible — may expose sensitive data.", s["SnapshotId"])
            self.log(f"EC2: {len(snaps)} owned snapshots.", "ok")
        self.run_async(work, done)

    # ── Elastic IPs ───────────────────────────────────────────────────────────
    def _run_eips(self):
        def work():
            ec2 = make_client("ec2", self.session)
            return call(ec2, "describe_addresses")
        def done(resp, err):
            if err:
                self.log(f"EC2 EIPs failed: {err}", "error")
                return
            for item in self._eip_tree.get_children():
                self._eip_tree.delete(item)
            for e in resp.get("Addresses", []):
                assoc = bool(e.get("InstanceId") or e.get("NetworkInterfaceId"))
                tag = "warn" if not assoc else ""
                self._eip_tree.insert("", "end", values=[e.get("AllocationId","—"), e.get("PublicIp","—"),
                    e.get("PrivateIpAddress","—"), e.get("InstanceId","—"),
                    e.get("Domain","—"), "✓" if assoc else "✗ Unused"], tags=(tag,))
                if not assoc:
                    self.add_finding("LOW", "EC2", f"Unassociated Elastic IP: {e.get('PublicIp')}",
                        "Unattached EIPs incur cost and may indicate forgotten resources.", e.get("AllocationId",""))
            self.log(f"EC2: {len(resp.get('Addresses', []))} Elastic IPs.", "ok")
        self.run_async(work, done)

    # ── AMIs ─────────────────────────────────────────────────────────────────
    def _run_amis(self):
        def work():
            ec2 = make_client("ec2", self.session)
            return call(ec2, "describe_images", Owners=["self"])
        def done(resp, err):
            if err:
                self.log(f"EC2 AMIs failed: {err}", "error")
                return
            for item in self._ami_tree.get_children():
                self._ami_tree.delete(item)
            for img in resp.get("Images", []):
                pub = img.get("Public", False)
                tag = "public" if pub else ""
                self._ami_tree.insert("", "end", values=[img["ImageId"], img.get("Name","—")[:35],
                    "⚠ PUBLIC" if pub else "private", img.get("State","—"), img.get("CreationDate","")[:10],
                    img.get("Description","")[:40]], tags=(tag,))
                if pub:
                    self.add_finding("HIGH", "EC2", f"Public AMI: {img['ImageId']}",
                        "AMI is publicly accessible — may contain sensitive configs.", img["ImageId"])
            self.log(f"EC2: {len(resp.get('Images', []))} owned AMIs.", "ok")
        self.run_async(work, done)
