"""
KAKU Modules — LAMBDA / RDS / NETWORK / GUARDDUTY / PRIVESC
Each is its own class in this file.
"""
import tkinter as tk
from tkinter import ttk
import json
from core.aws_client import make_client, call, paginate, AWSClientError
from ui.theme import (BG, CARD, ACCENT, ACCENT2, ACCENT3, MUTED, WARN, CRITICAL, HIGH, LOW,
                      MONO_SM, BOLD,
                      page_header, output_box, write, clear_txt, run_btn, sep,
                      make_table, apply_ttk_style)


# ══════════════════════════════════════════════════════════════════════════════
# LAMBDA MODULE
# ══════════════════════════════════════════════════════════════════════════════
class LambdaModule(tk.Frame):
    NAME = "LAMBDA"
    ICON = "▸"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        from modules.base import run_async_fallback
        self.run_async   = run_async_fn or run_async_fallback
        self._build()

    def _build(self):
        page_header(self, "▸  LAMBDA",
                    "— Functions · Environment Variables · Policies · Layers")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  LIST FUNCTIONS",       self._run_functions, ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Show Env Vars",         self._show_env,      ACCENT3).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Resource Policy",       self._show_policy,   ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        t_fn = tk.Frame(nb, bg=CARD)
        nb.add(t_fn, text="  FUNCTIONS  ")
        fcols = ["Name", "Runtime", "Timeout", "Memory", "Env Vars", "Role", "Modified"]
        fw    = [200, 110, 75, 75, 70, 220, 130]
        ff, self._fn_tree = make_table(t_fn, fcols, fw, 16)
        ff.pack(fill="both", expand=True, padx=8, pady=8)

        t_detail = tk.Frame(nb, bg=CARD)
        nb.add(t_detail, text="  DETAIL / ENV  ")
        df, self._fn_out = output_box(t_detail, height=22)
        df.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._fn_out, "Select a function and click 'Show Env Vars' or 'Resource Policy'.\n", "muted")

        nb.pack(fill="both", expand=True)
        self._nb = nb
        self._fn_data = {}

    def _run_functions(self):
        try:
            lam  = make_client("lambda", self.session)
            fns  = paginate(lam, "list_functions", "Functions")
            for item in self._fn_tree.get_children():
                self._fn_tree.delete(item)
            self._fn_data = {}
            for f in fns:
                env_count = len(f.get("Environment", {}).get("Variables", {}))
                tag = "warn" if env_count > 0 else ""
                self._fn_tree.insert("", "end", values=[
                    f["FunctionName"], f.get("Runtime","?"),
                    f"{f.get('Timeout','?')}s", f"{f.get('MemorySize','?')}MB",
                    env_count, f.get("Role","?")[-50:],
                    f.get("LastModified","")[:16]], tags=(tag,))
                self._fn_data[f["FunctionName"]] = f
                if env_count > 0:
                    self.add_finding("MEDIUM","LAMBDA",
                        f"Lambda function with {env_count} env vars: {f['FunctionName']}",
                        "Environment variables may contain secrets, keys, or credentials.",
                        f["FunctionArn"])
                self.session.add_loot("lambda", f["FunctionName"], f.get("FunctionArn",""))
            self.log(f"Lambda: {len(fns)} functions.", "ok")
        except AWSClientError as e:
            self.log(f"Lambda list failed: {e}", "error")

    def _show_env(self):
        sel = self._fn_tree.selection()
        if not sel:
            return
        name = str(self._fn_tree.item(sel[0])["values"][0])
        clear_txt(self._fn_out)
        write(self._fn_out, f"  Function: {name}\n\n", "head")
        fn = self._fn_data.get(name, {})
        env = fn.get("Environment", {}).get("Variables", {})
        if not env:
            write(self._fn_out, "  No environment variables.\n", "muted")
        else:
            write(self._fn_out, f"  Environment Variables ({len(env)}):\n\n", "subhead")
            for k, v in env.items():
                write(self._fn_out, f"  {k:<35} = ", "key")
                write(self._fn_out, f"{v}\n", "critical")
            self.session.add_loot("lambda_env", name, env)
        write(self._fn_out, f"\n  Role : {fn.get('Role','?')}\n", "data")
        write(self._fn_out, f"  ARN  : {fn.get('FunctionArn','?')}\n", "muted")
        self._nb.select(1)

    def _show_policy(self):
        sel = self._fn_tree.selection()
        if not sel:
            return
        name = str(self._fn_tree.item(sel[0])["values"][0])
        clear_txt(self._fn_out)
        write(self._fn_out, f"  Resource policy for: {name}\n\n", "head")
        try:
            lam  = make_client("lambda", self.session)
            resp = call(lam, "get_policy", FunctionName=name)
            raw  = resp.get("Policy","{}")
            try:
                parsed = json.dumps(json.loads(raw), indent=2)
            except Exception:
                parsed = raw
            write(self._fn_out, parsed + "\n", "data")
            if '"Principal": "*"' in parsed:
                write(self._fn_out, "\n  ⚠  POLICY ALLOWS PUBLIC INVOCATION!\n", "critical")
                self.add_finding("HIGH","LAMBDA",
                    f"Lambda function publicly invocable: {name}",
                    "Resource policy allows Principal: * to invoke the function.", name)
        except AWSClientError as e:
            write(self._fn_out, f"  {e}\n", "muted")
        self._nb.select(1)


# ══════════════════════════════════════════════════════════════════════════════
# RDS MODULE
# ══════════════════════════════════════════════════════════════════════════════
class RDSModule(tk.Frame):
    NAME = "RDS ENUM"
    ICON = "▸"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        from modules.base import run_async_fallback
        self.run_async   = run_async_fn or run_async_fallback
        self._build()

    def _build(self):
        page_header(self, "▸  RDS ENUMERATION",
                    "— DB Instances · Clusters · Snapshots · Subnet Groups")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  ALL",         self._run_all,       ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Instances",   self._run_instances,  ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Clusters",    self._run_clusters,   ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Snapshots",   self._run_snapshots,  ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        t_inst = tk.Frame(nb, bg=CARD)
        nb.add(t_inst, text="  INSTANCES  ")
        icols = ["DB ID", "Class", "Engine", "Status", "Endpoint", "Port", "Public", "Encrypted", "Multi-AZ", "Backup"]
        iw    = [170, 110, 130, 80, 220, 60, 65, 80, 70, 60]
        if_, self._inst_tree = make_table(t_inst, icols, iw, 14)
        if_.pack(fill="both", expand=True, padx=8, pady=8)

        t_cl = tk.Frame(nb, bg=CARD)
        nb.add(t_cl, text="  CLUSTERS  ")
        ccols = ["Cluster ID", "Engine", "Status", "Endpoint", "Multi-AZ", "Encrypted", "Deletion Protect"]
        cw    = [200, 130, 80, 230, 80, 80, 120]
        cf, self._cl_tree = make_table(t_cl, ccols, cw, 14)
        cf.pack(fill="both", expand=True, padx=8, pady=8)

        t_snap = tk.Frame(nb, bg=CARD)
        nb.add(t_snap, text="  SNAPSHOTS  ")
        scols = ["Snapshot ID", "DB ID", "Type", "Status", "Public", "Encrypted", "Created", "Size"]
        sw    = [180, 160, 100, 80, 65, 80, 140, 60]
        snap_f, self._snap_tree = make_table(t_snap, scols, sw, 14)
        snap_f.pack(fill="both", expand=True, padx=8, pady=8)

        nb.pack(fill="both", expand=True)

    def _run_all(self):
        self._run_instances()
        self._run_clusters()
        self._run_snapshots()

    def _run_instances(self):
        try:
            rds  = make_client("rds", self.session)
            resp = call(rds, "describe_db_instances")
            dbs  = resp.get("DBInstances", [])
            for item in self._inst_tree.get_children():
                self._inst_tree.delete(item)
            for db in dbs:
                pub  = db.get("PubliclyAccessible", False)
                enc  = db.get("StorageEncrypted", False)
                bkp  = db.get("BackupRetentionPeriod", 0)
                ep   = db.get("Endpoint",{})
                tag  = "public" if pub else ("warn" if not enc else "")
                self._inst_tree.insert("","end", values=[
                    db["DBInstanceIdentifier"], db["DBInstanceClass"],
                    f"{db['Engine']} {db.get('EngineVersion','')}",
                    db["DBInstanceStatus"],
                    ep.get("Address","—"), ep.get("Port","—"),
                    "⚠ YES" if pub else "no",
                    "✓" if enc else "✗",
                    "✓" if db.get("MultiAZ") else "no",
                    f"{bkp}d"], tags=(tag,))
                if pub:
                    self.add_finding("CRITICAL","RDS",
                        f"Publicly accessible RDS: {db['DBInstanceIdentifier']}",
                        "Database endpoint is reachable from the internet.", db["DBInstanceIdentifier"])
                if not enc:
                    self.add_finding("HIGH","RDS",
                        f"Unencrypted RDS instance: {db['DBInstanceIdentifier']}",
                        "Data at rest is not encrypted.", db["DBInstanceIdentifier"])
                if bkp == 0:
                    self.add_finding("MEDIUM","RDS",
                        f"RDS backup disabled: {db['DBInstanceIdentifier']}",
                        "Automated backups are turned off.", db["DBInstanceIdentifier"])
            self.log(f"RDS: {len(dbs)} instances.", "ok")
        except AWSClientError as e:
            self.log(f"RDS instances failed: {e}", "error")

    def _run_clusters(self):
        try:
            rds  = make_client("rds", self.session)
            resp = call(rds, "describe_db_clusters")
            cls  = resp.get("DBClusters", [])
            for item in self._cl_tree.get_children():
                self._cl_tree.delete(item)
            for c in cls:
                enc = c.get("StorageEncrypted", False)
                dp  = c.get("DeletionProtection", False)
                tag = "warn" if not dp or not enc else ""
                self._cl_tree.insert("","end", values=[
                    c["DBClusterIdentifier"], c.get("Engine","?"),
                    c["Status"], c.get("Endpoint","—"),
                    "✓" if c.get("MultiAZ") else "no",
                    "✓" if enc else "✗",
                    "✓" if dp else "✗ OFF"], tags=(tag,))
                if not dp:
                    self.add_finding("MEDIUM","RDS",
                        f"Cluster deletion protection off: {c['DBClusterIdentifier']}",
                        "Cluster can be accidentally or maliciously deleted.", c["DBClusterIdentifier"])
            self.log(f"RDS: {len(cls)} clusters.", "ok")
        except AWSClientError as e:
            self.log(f"RDS clusters failed: {e}", "error")

    def _run_snapshots(self):
        try:
            rds  = make_client("rds", self.session)
            resp = call(rds, "describe_db_snapshots", SnapshotType="manual")
            snaps = resp.get("DBSnapshots", [])
            for item in self._snap_tree.get_children():
                self._snap_tree.delete(item)
            for s in snaps:
                pub = s.get("PubliclyRestoreable", False) or s.get("Public", False)
                tag = "public" if pub else ""
                self._snap_tree.insert("","end", values=[
                    s["DBSnapshotIdentifier"], s.get("DBInstanceIdentifier","—"),
                    s.get("SnapshotType","?"), s.get("Status","?"),
                    "⚠ YES" if pub else "no",
                    "✓" if s.get("Encrypted") else "✗",
                    str(s.get("SnapshotCreateTime",""))[:16],
                    f"{s.get('AllocatedStorage','?')} GB"], tags=(tag,))
                if pub:
                    self.add_finding("CRITICAL","RDS",
                        f"Public RDS snapshot: {s['DBSnapshotIdentifier']}",
                        "Snapshot is publicly restorable — anyone can clone this database.",
                        s["DBSnapshotIdentifier"])
            self.log(f"RDS: {len(snaps)} manual snapshots.", "ok")
        except AWSClientError as e:
            self.log(f"RDS snapshots failed: {e}", "error")


# ══════════════════════════════════════════════════════════════════════════════
# NETWORK MODULE
# ══════════════════════════════════════════════════════════════════════════════
class NetworkModule(tk.Frame):
    NAME = "NETWORK"
    ICON = "▸"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        from modules.base import run_async_fallback
        self.run_async   = run_async_fn or run_async_fallback
        self._build()

    def _build(self):
        page_header(self, "▸  NETWORK",
                    "— VPCs · Subnets · IGWs · Route Tables · NACLs · Peering")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  ALL",          self._run_all,     ACCENT).pack(side="left", padx=(0,5))
        run_btn(btn_row, "  VPCs",         self._run_vpcs,    ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Subnets",      self._run_subnets, ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Route Tables", self._run_routes,  ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  NACLs",        self._run_nacls,   ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  VPC Peering",  self._run_peering, ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        t_vpc = tk.Frame(nb, bg=CARD)
        nb.add(t_vpc, text="  VPCs  ")
        vc = ["VPC ID", "CIDR", "Default", "State", "Name", "DNS Support", "DNS Hostnames"]
        vw = [140, 130, 70, 80, 180, 95, 105]
        vf, self._vpc_tree = make_table(t_vpc, vc, vw, 12)
        vf.pack(fill="both", expand=True, padx=8, pady=8)

        t_sub = tk.Frame(nb, bg=CARD)
        nb.add(t_sub, text="  SUBNETS  ")
        sc = ["Subnet ID", "VPC", "CIDR", "AZ", "Auto-Public IP", "Available IPs", "Name"]
        sw = [140, 130, 120, 110, 100, 100, 160]
        sf, self._sub_tree = make_table(t_sub, sc, sw, 12)
        sf.pack(fill="both", expand=True, padx=8, pady=8)

        t_rt = tk.Frame(nb, bg=CARD)
        nb.add(t_rt, text="  ROUTE TABLES  ")
        rtc = ["Table ID", "VPC", "Main", "Destinations", "Targets"]
        rtw = [150, 130, 60, 200, 250]
        rtf, self._rt_tree = make_table(t_rt, rtc, rtw, 12)
        rtf.pack(fill="both", expand=True, padx=8, pady=8)

        t_nacl = tk.Frame(nb, bg=CARD)
        nb.add(t_nacl, text="  NACLs  ")
        nc = ["NACL ID", "VPC", "Default", "Inbound Rules", "Outbound Rules"]
        nw = [150, 130, 70, 250, 250]
        nf, self._nacl_tree = make_table(t_nacl, nc, nw, 12)
        nf.pack(fill="both", expand=True, padx=8, pady=8)

        t_peer = tk.Frame(nb, bg=CARD)
        nb.add(t_peer, text="  VPC PEERING  ")
        pc = ["Connection ID", "Status", "Requester VPC", "Accepter VPC", "Requester Account"]
        pw = [180, 100, 150, 150, 150]
        pf, self._peer_tree = make_table(t_peer, pc, pw, 12)
        pf.pack(fill="both", expand=True, padx=8, pady=8)

        nb.pack(fill="both", expand=True)

    def _run_all(self):
        self._run_vpcs()
        self._run_subnets()
        self._run_routes()
        self._run_nacls()
        self._run_peering()

    def _run_vpcs(self):
        try:
            ec2  = make_client("ec2", self.session)
            vpcs = paginate(ec2, "describe_vpcs", "Vpcs")
            for item in self._vpc_tree.get_children():
                self._vpc_tree.delete(item)
            for v in vpcs:
                name = next((t["Value"] for t in (v.get("Tags") or []) if t["Key"]=="Name"), "—")
                is_default = v.get("IsDefault", False)
                tag = "warn" if is_default else ""
                self._vpc_tree.insert("","end", values=[
                    v["VpcId"], v["CidrBlock"],
                    "⚠ YES" if is_default else "no",
                    v.get("State","?"), name,
                    v.get("EnableDnsSupport","?"),
                    v.get("EnableDnsHostnames","?")], tags=(tag,))
                if is_default:
                    self.add_finding("LOW","NETWORK",
                        f"Default VPC in use: {v['VpcId']}",
                        "Default VPCs have broad defaults. Use custom VPCs for production.",
                        v["VpcId"])
            self.log(f"Network: {len(vpcs)} VPCs.", "ok")
        except AWSClientError as e:
            self.log(f"VPC enum failed: {e}", "error")

    def _run_subnets(self):
        try:
            ec2  = make_client("ec2", self.session)
            subs = paginate(ec2, "describe_subnets", "Subnets")
            for item in self._sub_tree.get_children():
                self._sub_tree.delete(item)
            for s in subs:
                pub  = s.get("MapPublicIpOnLaunch", False)
                name = next((t["Value"] for t in (s.get("Tags") or []) if t["Key"]=="Name"), "—")
                tag  = "warn" if pub else ""
                self._sub_tree.insert("","end", values=[
                    s["SubnetId"], s.get("VpcId","?"),
                    s["CidrBlock"], s.get("AvailabilityZone","?"),
                    "YES" if pub else "no",
                    s.get("AvailableIpAddressCount","?"),
                    name], tags=(tag,))
            self.log(f"Network: {len(subs)} subnets.", "ok")
        except AWSClientError as e:
            self.log(f"Subnets failed: {e}", "error")

    def _run_routes(self):
        try:
            ec2  = make_client("ec2", self.session)
            rts  = paginate(ec2, "describe_route_tables", "RouteTables")
            for item in self._rt_tree.get_children():
                self._rt_tree.delete(item)
            for rt in rts:
                main = any(a.get("Main") for a in rt.get("Associations",[]))
                dests = [r.get("DestinationCidrBlock","?") for r in rt.get("Routes",[])]
                tgts  = []
                for r in rt.get("Routes",[]):
                    tgt = (r.get("GatewayId") or r.get("NatGatewayId") or
                           r.get("InstanceId") or r.get("TransitGatewayId") or "local")
                    tgts.append(tgt)
                has_igw = any("igw-" in t for t in tgts)
                tag = "warn" if has_igw else ""
                self._rt_tree.insert("","end", values=[
                    rt["RouteTableId"], rt.get("VpcId","?"),
                    "✓" if main else "no",
                    ", ".join(dests[:3]),
                    ", ".join(t for t in tgts[:3])], tags=(tag,))
            self.log(f"Network: {len(rts)} route tables.", "ok")
        except AWSClientError as e:
            self.log(f"Route tables failed: {e}", "error")

    def _run_nacls(self):
        try:
            ec2   = make_client("ec2", self.session)
            nacls = paginate(ec2, "describe_network_acls", "NetworkAcls")
            for item in self._nacl_tree.get_children():
                self._nacl_tree.delete(item)
            for n in nacls:
                inbound  = n.get("Entries",[])
                in_rules  = [e for e in inbound if not e.get("Egress")]
                out_rules = [e for e in inbound if e.get("Egress")]
                def fmt(rules):
                    return " | ".join(
                        f"#{r['RuleNumber']} {r.get('CidrBlock','?')} {r.get('Protocol','?')} {r.get('RuleAction','?')}"
                        for r in sorted(rules, key=lambda x: x["RuleNumber"])[:3])
                self._nacl_tree.insert("","end", values=[
                    n["NetworkAclId"], n.get("VpcId","?"),
                    "✓" if n.get("IsDefault") else "no",
                    fmt(in_rules)[:80], fmt(out_rules)[:80]])
            self.log(f"Network: {len(nacls)} NACLs.", "ok")
        except AWSClientError as e:
            self.log(f"NACLs failed: {e}", "error")

    def _run_peering(self):
        try:
            ec2   = make_client("ec2", self.session)
            peers = paginate(ec2, "describe_vpc_peering_connections", "VpcPeeringConnections")
            for item in self._peer_tree.get_children():
                self._peer_tree.delete(item)
            for p in peers:
                status = p["Status"]["Code"]
                req    = p.get("RequesterVpcInfo",{})
                acc    = p.get("AccepterVpcInfo",{})
                self._peer_tree.insert("","end", values=[
                    p["VpcPeeringConnectionId"], status,
                    req.get("VpcId","?"), acc.get("VpcId","?"),
                    req.get("OwnerId","?")])
                if req.get("OwnerId") != acc.get("OwnerId"):
                    self.add_finding("MEDIUM","NETWORK",
                        f"Cross-account VPC peering: {p['VpcPeeringConnectionId']}",
                        "VPC is peered to a different AWS account — verify this is intentional.",
                        p["VpcPeeringConnectionId"])
            self.log(f"Network: {len(peers)} peering connections.", "ok")
        except AWSClientError as e:
            self.log(f"VPC peering failed: {e}", "error")


# ══════════════════════════════════════════════════════════════════════════════
# GUARDDUTY MODULE
# ══════════════════════════════════════════════════════════════════════════════
class GuardDutyModule(tk.Frame):
    NAME = "GUARDDUTY"
    ICON = "▸"

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        from modules.base import run_async_fallback
        self.run_async   = run_async_fn or run_async_fallback
        self._build()

    def _build(self):
        page_header(self, "▸  GUARDDUTY",
                    "— Detector Status · Findings · IP Sets · Threat Intel Feeds")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  CHECK STATUS",   self._run_status,   ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "▶  LIST FINDINGS",  self._run_findings, ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        t_status = tk.Frame(nb, bg=CARD)
        nb.add(t_status, text="  DETECTOR STATUS  ")
        sf, self._status_out = output_box(t_status, height=16)
        sf.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._status_out, "Run 'Check Status' to see GuardDuty detector configuration.\n", "muted")

        t_findings = tk.Frame(nb, bg=CARD)
        nb.add(t_findings, text="  FINDINGS  ")
        fcols = ["Finding ID", "Type", "Severity", "Region", "Account", "Updated"]
        fw    = [140, 340, 80, 110, 120, 140]
        ff, self._find_tree = make_table(t_findings, fcols, fw, 18)
        ff.pack(fill="both", expand=True, padx=8, pady=8)

        nb.pack(fill="both", expand=True)
        self._nb = nb
        self._detector_id = None

    def _run_status(self):
        clear_txt(self._status_out)
        try:
            gd      = make_client("guardduty", self.session)
            resp    = call(gd, "list_detectors")
            dets    = resp.get("DetectorIds", [])

            if not dets:
                write(self._status_out, "  ✗  GUARDDUTY IS NOT ENABLED!\n\n", "critical")
                write(self._status_out, "  No detectors found in this region.\n", "warn")
                write(self._status_out, "  Enable GuardDuty to detect threats in real time.\n", "warn")
                self.add_finding("HIGH","GUARDDUTY",
                    "GuardDuty not enabled",
                    "GuardDuty threat detection is disabled in this region.", self.session.region)
                self.log("GuardDuty: NOT enabled.", "warn")
                return

            self._detector_id = dets[0]
            det = call(gd, "get_detector", DetectorId=self._detector_id)
            status  = det.get("Status","?")
            updated = det.get("UpdatedAt","?")
            freq    = det.get("FindingPublishingFrequency","?")

            write(self._status_out, f"  ✓  GuardDuty ENABLED\n\n", "ok")
            write(self._status_out, f"  Detector ID        : {self._detector_id}\n", "data")
            write(self._status_out, f"  Status             : {status}\n",
                  "ok" if status == "ENABLED" else "warn")
            write(self._status_out, f"  Region             : {self.session.region}\n", "data")
            write(self._status_out, f"  Updated            : {updated}\n", "muted")
            write(self._status_out, f"  Publishing Freq    : {freq}\n", "data")

            # Data sources
            ds = det.get("DataSources", {})
            write(self._status_out, "\n  Data Sources:\n", "subhead")
            for src, label in [
                ("CloudTrail","CloudTrail"), ("DNSLogs","DNS Logs"),
                ("FlowLogs","VPC Flow Logs"), ("S3Logs","S3 Logs"),
                ("Kubernetes","Kubernetes"), ("MalwareProtection","Malware Protection")]:
                enabled = ds.get(src, {}).get("Status","DISABLED") == "ENABLED"
                write(self._status_out, f"    {label:<25} : ", "key")
                write(self._status_out, "✓ Enabled\n" if enabled else "✗ Disabled\n",
                      "ok" if enabled else "warn")

            self.log(f"GuardDuty: detector {self._detector_id} — {status}.", "ok")

        except AWSClientError as e:
            write(self._status_out, f"\n  ✗  {e}\n", "error")
            self.log(f"GuardDuty status failed: {e}", "error")

    def _run_findings(self):
        if not self._detector_id:
            self._run_status()
            if not self._detector_id:
                return
        try:
            gd   = make_client("guardduty", self.session)
            resp = call(gd, "list_findings", DetectorId=self._detector_id,
                        MaxResults=50)
            ids  = resp.get("FindingIds", [])
            if not ids:
                self.log("GuardDuty: no findings.", "ok")
                return
            details = call(gd, "get_findings", DetectorId=self._detector_id, FindingIds=ids)
            for item in self._find_tree.get_children():
                self._find_tree.delete(item)
            for f in details.get("Findings", []):
                sev = f.get("Severity", 0)
                tag = "critical" if sev >= 7 else ("high" if sev >= 4 else "medium")
                self._find_tree.insert("","end", values=[
                    f.get("Id","?")[:16]+"...",
                    f.get("Type","?"),
                    sev, f.get("Region","?"),
                    f.get("AccountId","?"),
                    f.get("UpdatedAt","?")[:16]], tags=(tag,))
                if sev >= 7:
                    self.add_finding("CRITICAL","GUARDDUTY",
                        f"GuardDuty: {f.get('Type','')}",
                        f"Severity {sev} — {f.get('Description','')}",
                        f.get("Id","?"))
                elif sev >= 4:
                    self.add_finding("HIGH","GUARDDUTY",
                        f"GuardDuty: {f.get('Type','')}",
                        f"Severity {sev}",
                        f.get("Id","?"))
            self.log(f"GuardDuty: {len(ids)} findings retrieved.", "ok")
            self._nb.select(1)
        except AWSClientError as e:
            self.log(f"GuardDuty findings failed: {e}", "error")


# ══════════════════════════════════════════════════════════════════════════════
# PRIVILEGE ESCALATION MODULE
# ══════════════════════════════════════════════════════════════════════════════
class PrivescModule(tk.Frame):
    NAME = "PRIVESC"
    ICON = "▸"

    VECTORS = [
        ("iam:CreatePolicyVersion",
         "Create a new default policy version with full permissions",
         "CRITICAL"),
        ("iam:SetDefaultPolicyVersion",
         "Revert to an older permissive policy version",
         "CRITICAL"),
        ("iam:PassRole + ec2:RunInstances",
         "Launch EC2 instance with an admin IAM role attached",
         "CRITICAL"),
        ("iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction",
         "Create and invoke Lambda with an admin role",
         "CRITICAL"),
        ("iam:PassRole + lambda:UpdateFunctionCode",
         "Overwrite existing Lambda to exfiltrate credentials",
         "HIGH"),
        ("iam:CreateAccessKey",
         "Create a new access key for another IAM user",
         "HIGH"),
        ("iam:UpdateLoginProfile",
         "Reset another user's console password",
         "HIGH"),
        ("iam:AttachUserPolicy",
         "Attach AdministratorAccess policy to self",
         "CRITICAL"),
        ("iam:AttachGroupPolicy",
         "Attach privileged policy to a group you are in",
         "HIGH"),
        ("iam:PutUserPolicy",
         "Add inline policy with full permissions to self",
         "CRITICAL"),
        ("sts:AssumeRole",
         "Assume a role with broader permissions than current identity",
         "HIGH"),
        ("iam:CreateRole + iam:AttachRolePolicy + iam:PassRole",
         "Create a new admin role and attach it to a service",
         "CRITICAL"),
        ("ec2:AssociateIamInstanceProfile",
         "Replace running EC2 instance's IAM role to gain its permissions",
         "HIGH"),
        ("iam:AddUserToGroup",
         "Add self to a group with admin privileges",
         "HIGH"),
        ("glue:CreateDevEndpoint + iam:PassRole",
         "Spin up Glue dev endpoint with admin role to get credentials",
         "HIGH"),
        ("cloudformation:CreateStack + iam:PassRole",
         "Deploy CloudFormation stack that creates privileged resources",
         "HIGH"),
        ("datapipeline:CreatePipeline + iam:PassRole",
         "Create data pipeline that executes as privileged role",
         "MEDIUM"),
    ]

    def __init__(self, parent, session, log_fn, finding_fn, run_async_fn=None):
        super().__init__(parent, bg=BG)
        self.session     = session
        self.log         = log_fn
        self.add_finding = finding_fn
        from modules.base import run_async_fallback
        self.run_async   = run_async_fn or run_async_fallback
        self._build()

    def _build(self):
        page_header(self, "▸  PRIVILEGE ESCALATION",
                    "— IAM permission-based escalation path detection")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        warn_bar = tk.Frame(body, bg="#1a1200", padx=12, pady=6)
        warn_bar.pack(fill="x", pady=(0,8))
        tk.Label(warn_bar, text="⚠  For authorized penetration testing only. Ensure you have explicit written permission.",
                 bg="#1a1200", fg=WARN, font=("Courier", 9)).pack(side="left")

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  CHECK CURRENT USER PERMISSIONS",
                self._run_check, ACCENT3).pack(side="left", padx=(0,6))
        run_btn(btn_row, "▶  SIMULATE ALL VECTORS",
                self._run_all_vectors, ACCENT).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        # Known vectors reference
        t_ref = tk.Frame(nb, bg=CARD)
        nb.add(t_ref, text="  VECTOR REFERENCE  ")
        rcols = ["Actions Required", "Technique", "Severity"]
        rw    = [300, 370, 80]
        rf, self._ref_tree = make_table(t_ref, rcols, rw, 16)
        rf.pack(fill="both", expand=True, padx=8, pady=8)
        for action, desc, sev in self.VECTORS:
            tag = sev.lower()
            self._ref_tree.insert("","end", values=[action, desc, sev], tags=(tag,))

        # Live check results
        t_check = tk.Frame(nb, bg=CARD)
        nb.add(t_check, text="  LIVE CHECK  ")
        cf, self._check_out = output_box(t_check, height=22)
        cf.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._check_out, "Run 'Check Current User Permissions' to evaluate the active identity.\n", "muted")

        nb.pack(fill="both", expand=True)
        self._nb = nb

    def _run_check(self):
        clear_txt(self._check_out)
        write(self._check_out, "╔══════════════════════════════════════════════╗\n", "head")
        write(self._check_out, "║   PRIVILEGE ESCALATION — LIVE PERMISSION CHECK  ║\n", "head")
        write(self._check_out, "╚══════════════════════════════════════════════╝\n\n", "head")
        write(self._check_out, "  Fetching current IAM policies and attached permissions...\n\n", "muted")

        try:
            iam = make_client("iam", self.session)
            sts = make_client("sts", self.session)
            ident = call(sts, "get_caller_identity")
            arn   = ident.get("Arn","?")
            username = arn.split("/")[-1]

            write(self._check_out, f"  Identity : {arn}\n\n", "data")

            # Collect all policies for this user
            all_perms = set()
            try:
                # User attached policies
                attached = call(iam, "list_attached_user_policies", UserName=username)
                for p in attached.get("AttachedPolicies",[]):
                    ver = call(iam, "get_policy", PolicyArn=p["PolicyArn"])
                    vid = ver["Policy"]["DefaultVersionId"]
                    doc = call(iam, "get_policy_version",
                               PolicyArn=p["PolicyArn"], VersionId=vid)
                    stmts = doc["PolicyVersion"]["Document"]["Statement"]
                    if isinstance(stmts, dict):
                        stmts = [stmts]
                    for s in stmts:
                        acts = s.get("Action",[])
                        if isinstance(acts, str):
                            acts = [acts]
                        if s.get("Effect") == "Allow":
                            all_perms.update(acts)
            except AWSClientError as e:
                write(self._check_out, f"  (Could not enumerate policies: {e})\n", "muted")

            write(self._check_out, f"  Detected {len(all_perms)} allowed actions. Checking vectors...\n\n", "subhead")

            # Wildcard check
            if "*" in all_perms or "iam:*" in all_perms:
                write(self._check_out, "  ⚠  WILDCARD PERMISSION DETECTED — Full admin access likely!\n\n", "critical")
                self.add_finding("CRITICAL","PRIVESC",
                    "Wildcard (*) IAM permission detected",
                    f"Identity {arn} has * permission — full AWS access.", arn)

            found = 0
            for action, desc, sev in self.VECTORS:
                needed = [a.strip() for a in action.split("+")]
                has_all = all(
                    any(
                        n == p or
                        (n.split(":")[0] + ":*") in all_perms or
                        "*" in all_perms
                        for p in all_perms
                    )
                    for n in needed
                )
                if has_all:
                    found += 1
                    color = "critical" if sev == "CRITICAL" else "high"
                    write(self._check_out, f"  [{sev}] ", color)
                    write(self._check_out, f"{action}\n", "subhead")
                    write(self._check_out, f"         → {desc}\n\n", "data")
                    self.add_finding(sev,"PRIVESC",
                        f"PrivEsc vector available: {action}", desc, arn)

            if found == 0:
                write(self._check_out, "  ✓ No obvious privilege escalation vectors found.\n", "ok")
            else:
                write(self._check_out, f"\n  ⚠  {found} escalation vector(s) detected!\n", "critical")

            self.log(f"PrivEsc: {found} vectors found for {username}.", "warn" if found else "ok")
            self._nb.select(1)

        except AWSClientError as e:
            write(self._check_out, f"\n  ✗  {e}\n", "error")
            self.log(f"PrivEsc check failed: {e}", "error")

    def _run_all_vectors(self):
        """Just highlights all known vectors in the reference table."""
        self._nb.select(0)
        self.log(f"PrivEsc: {len(self.VECTORS)} known vectors loaded in reference tab.", "info")
