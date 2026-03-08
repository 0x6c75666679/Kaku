"""
KAKU Extra Modules — KMS · CLOUDWATCH · SNS/SQS · ECS/EKS
"""
import tkinter as tk
from tkinter import ttk
import json
from core.aws_client import make_client, call, paginate, AWSClientError
from ui.theme import (BG, CARD, ACCENT, ACCENT2, ACCENT3, MUTED, WARN, CRITICAL,
                      MONO_SM, BOLD,
                      page_header, output_box, write, clear_txt, run_btn, sep,
                      make_table, apply_ttk_style)


# ══════════════════════════════════════════════════════════════════════════════
# KMS MODULE
# ══════════════════════════════════════════════════════════════════════════════
class KMSModule(tk.Frame):
    NAME = "KMS"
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
        page_header(self, "▸  KMS", "— Keys · Key Policies · Grants · Rotation Status")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  LIST KEYS",      self._run_keys,   ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "  Key Policy",     self._run_policy, ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")
        t_keys = tk.Frame(nb, bg=CARD)
        nb.add(t_keys, text="  KEYS  ")
        kcols = ["Key ID", "Alias", "State", "Origin", "Rotation", "Manager", "Created"]
        kw    = [160, 200, 80, 80, 80, 90, 140]
        kf, self._key_tree = make_table(t_keys, kcols, kw, 16)
        kf.pack(fill="both", expand=True, padx=8, pady=8)

        t_pol = tk.Frame(nb, bg=CARD)
        nb.add(t_pol, text="  KEY POLICY  ")
        pf, self._pol_out = output_box(t_pol, height=20)
        pf.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._pol_out, "Select a key and click 'Key Policy' to view its resource policy.\n","muted")

        nb.pack(fill="both", expand=True)
        self._nb = nb

    def _run_keys(self):
        try:
            kms   = make_client("kms", self.session)
            keys  = paginate(kms, "list_keys", "Keys")
            # Get aliases
            aliases = paginate(kms, "list_aliases", "Aliases")
            alias_map = {a.get("TargetKeyId",""):a.get("AliasName","") for a in aliases}

            for item in self._key_tree.get_children():
                self._key_tree.delete(item)

            for k in keys:
                kid = k["KeyId"]
                try:
                    meta = call(kms, "describe_key", KeyId=kid)["KeyMetadata"]
                    state  = meta.get("KeyState","?")
                    origin = meta.get("Origin","?")
                    mgr    = meta.get("KeyManager","?")
                    alias  = alias_map.get(kid, "—")
                    created = str(meta.get("CreationDate",""))[:10]
                    # Check rotation
                    try:
                        rot = call(kms, "get_key_rotation_status", KeyId=kid)
                        rotation = "✓" if rot.get("KeyRotationEnabled") else "✗"
                        if not rot.get("KeyRotationEnabled") and mgr == "CUSTOMER":
                            self.add_finding("MEDIUM","KMS",
                                f"KMS key rotation disabled: {alias or kid}",
                                "Customer-managed keys should have automatic rotation enabled.", kid)
                    except AWSClientError:
                        rotation = "N/A"
                    tag = "warn" if rotation == "✗" and mgr == "CUSTOMER" else ""
                    self._key_tree.insert("","end", values=[
                        kid[:20]+"...", alias, state, origin, rotation, mgr, created], tags=(tag,))
                    self.session.add_loot("kms", kid, {"alias": alias, "state": state})
                except AWSClientError:
                    pass

            self.log(f"KMS: {len(keys)} keys.", "ok")
        except AWSClientError as e:
            self.log(f"KMS keys failed: {e}", "error")

    def _run_policy(self):
        sel = self._key_tree.selection()
        if not sel:
            return
        kid = str(self._key_tree.item(sel[0])["values"][0]).replace("...","")
        clear_txt(self._pol_out)
        write(self._pol_out, f"  Key policy for: {kid}\n\n","subhead")
        try:
            kms  = make_client("kms", self.session)
            resp = call(kms, "get_key_policy", KeyId=kid, PolicyName="default")
            try:
                pretty = json.dumps(json.loads(resp["Policy"]), indent=2)
            except Exception:
                pretty = resp["Policy"]
            write(self._pol_out, pretty + "\n","data")
            if '"Principal": "*"' in pretty or '"AWS": "*"' in pretty:
                write(self._pol_out, "\n  ⚠  KEY POLICY ALLOWS PUBLIC PRINCIPAL!\n","critical")
                self.add_finding("CRITICAL","KMS","KMS key accessible by public",
                    "Key policy has Principal: * — key decryption is publicly allowed.", kid)
        except AWSClientError as e:
            write(self._pol_out, f"  {e}\n","error")
        self._nb.select(1)


# ══════════════════════════════════════════════════════════════════════════════
# CLOUDWATCH / CONFIG MODULE
# ══════════════════════════════════════════════════════════════════════════════
class CloudWatchModule(tk.Frame):
    NAME = "CLOUDWATCH"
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
        page_header(self, "▸  CLOUDWATCH", "— Alarms · Log Groups · Metrics · AWS Config")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  ALL",          self._run_all,       ACCENT).pack(side="left", padx=(0,5))
        run_btn(btn_row, "  Alarms",       self._run_alarms,    ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  Log Groups",   self._run_logs,      ACCENT2).pack(side="left", padx=(0,4))
        run_btn(btn_row, "  AWS Config",   self._run_config,    ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        t_alarms = tk.Frame(nb, bg=CARD)
        nb.add(t_alarms, text="  ALARMS  ")
        acols = ["Name", "State", "Metric", "Namespace", "Threshold", "Actions"]
        aw    = [220, 80, 160, 130, 100, 200]
        af, self._alarm_tree = make_table(t_alarms, acols, aw, 16)
        af.pack(fill="both", expand=True, padx=8, pady=8)

        t_logs = tk.Frame(nb, bg=CARD)
        nb.add(t_logs, text="  LOG GROUPS  ")
        lcols = ["Log Group", "Retention (days)", "Size (bytes)", "Created", "Metric Filters"]
        lw    = [280, 120, 130, 140, 110]
        lf, self._log_tree = make_table(t_logs, lcols, lw, 16)
        lf.pack(fill="both", expand=True, padx=8, pady=8)

        t_cfg = tk.Frame(nb, bg=CARD)
        nb.add(t_cfg, text="  AWS CONFIG  ")
        cf, self._cfg_out = output_box(t_cfg, height=20)
        cf.pack(fill="both", expand=True, padx=8, pady=8)
        write(self._cfg_out,"Run 'AWS Config' to check compliance recording status.\n","muted")

        nb.pack(fill="both", expand=True)

    def _run_all(self):
        self._run_alarms()
        self._run_logs()
        self._run_config()

    def _run_alarms(self):
        try:
            cw     = make_client("cloudwatch", self.session)
            alarms = paginate(cw, "describe_alarms", "MetricAlarms")
            for item in self._alarm_tree.get_children():
                self._alarm_tree.delete(item)
            in_alarm = 0
            for a in alarms:
                state = a.get("StateValue","?")
                tag   = "critical" if state == "ALARM" else ""
                if state == "ALARM":
                    in_alarm += 1
                self._alarm_tree.insert("","end", values=[
                    a.get("AlarmName","?")[:40], state,
                    a.get("MetricName","?"), a.get("Namespace","?"),
                    a.get("Threshold","?"),
                    ", ".join(a.get("AlarmActions",[]))[:50]], tags=(tag,))
            if in_alarm:
                self.add_finding("HIGH","CLOUDWATCH",
                    f"{in_alarm} CloudWatch alarms currently in ALARM state",
                    "Active alarms indicate potential issues requiring attention.", "CloudWatch")
            self.log(f"CloudWatch: {len(alarms)} alarms, {in_alarm} in ALARM.", "ok")
        except AWSClientError as e:
            self.log(f"CloudWatch alarms failed: {e}", "error")

    def _run_logs(self):
        try:
            logs   = make_client("logs", self.session)
            groups = paginate(logs, "describe_log_groups", "logGroups")
            for item in self._log_tree.get_children():
                self._log_tree.delete(item)
            no_retention = 0
            for g in groups:
                ret = g.get("retentionInDays","Never expires")
                tag = "warn" if ret == "Never expires" else ""
                if ret == "Never expires":
                    no_retention += 1
                self._log_tree.insert("","end", values=[
                    g.get("logGroupName","?")[:55], ret,
                    g.get("storedBytes","?"),
                    str(g.get("creationTime",""))[:10],
                    g.get("metricFilterCount",0)], tags=(tag,))
            if no_retention:
                self.add_finding("LOW","CLOUDWATCH",
                    f"{no_retention} log groups with no retention policy",
                    "Log groups without retention may accumulate unbounded cost.", "CloudWatch Logs")
            self.log(f"CloudWatch Logs: {len(groups)} log groups.", "ok")
        except AWSClientError as e:
            self.log(f"CloudWatch Logs failed: {e}", "error")

    def _run_config(self):
        clear_txt(self._cfg_out)
        try:
            cfg      = make_client("config", self.session)
            recorders = call(cfg, "describe_configuration_recorders")
            recs     = recorders.get("ConfigurationRecorders",[])
            statuses = call(cfg, "describe_configuration_recorder_status")
            sts      = statuses.get("ConfigurationRecordersStatus",[])
            rules    = paginate(cfg, "describe_config_rules", "ConfigRules")

            if not recs:
                write(self._cfg_out,"  ✗  AWS CONFIG IS NOT CONFIGURED!\n\n","critical")
                write(self._cfg_out,"  Resource configuration changes are not being tracked.\n","warn")
                self.add_finding("HIGH","CLOUDWATCH","AWS Config not enabled",
                    "AWS Config provides resource inventory and compliance tracking.", self.session.region)
            else:
                write(self._cfg_out,f"  ✓  {len(recs)} recorder(s) configured\n\n","ok")
                for rec in recs:
                    status = next((s for s in sts if s.get("name")==rec.get("name")),{})
                    write(self._cfg_out,f"  Recorder : {rec.get('name','?')}\n","subhead")
                    write(self._cfg_out,f"  Recording: {'✓ Yes' if status.get('recording') else '✗ NO'}\n",
                          "ok" if status.get("recording") else "critical")
                    write(self._cfg_out,f"  Last OK  : {str(status.get('lastSuccessfulDeliveryTime','?'))[:16]}\n","data")

                write(self._cfg_out,f"\n  Config Rules: {len(rules)}\n","subhead")
                for r in rules[:10]:
                    state = r.get("ConfigRuleState","?")
                    write(self._cfg_out,f"  • {r.get('ConfigRuleName','?')[:50]:.<60}{state}\n",
                          "ok" if state=="ACTIVE" else "warn")

            self.log(f"AWS Config: {len(recs)} recorders, {len(rules)} rules.", "ok")
        except AWSClientError as e:
            write(self._cfg_out,f"\n  ✗  {e}\n","error")
            self.log(f"AWS Config check failed: {e}", "error")


# ══════════════════════════════════════════════════════════════════════════════
# SNS / SQS MODULE
# ══════════════════════════════════════════════════════════════════════════════
class SNSSQSModule(tk.Frame):
    NAME = "SNS / SQS"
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
        page_header(self, "▸  SNS / SQS", "— Topics · Queues · Policies · Subscriptions")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  SNS Topics",  self._run_sns, ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "▶  SQS Queues",  self._run_sqs, ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        t_sns = tk.Frame(nb, bg=CARD)
        nb.add(t_sns, text="  SNS TOPICS  ")
        scols = ["Topic ARN", "Display Name", "Subscriptions", "Policy"]
        sw    = [320, 160, 110, 65]
        sf, self._sns_tree = make_table(t_sns, scols, sw, 16)
        sf.pack(fill="both", expand=True, padx=8, pady=8)

        t_sqs = tk.Frame(nb, bg=CARD)
        nb.add(t_sqs, text="  SQS QUEUES  ")
        qcols = ["Queue URL", "Messages", "In-Flight", "Delay", "Retention (s)", "Encrypted"]
        qw    = [310, 90, 90, 70, 110, 80]
        qf, self._sqs_tree = make_table(t_sqs, qcols, qw, 16)
        qf.pack(fill="both", expand=True, padx=8, pady=8)

        nb.pack(fill="both", expand=True)

    def _run_sns(self):
        try:
            sns    = make_client("sns", self.session)
            topics = paginate(sns, "list_topics", "Topics")
            for item in self._sns_tree.get_children():
                self._sns_tree.delete(item)
            for t in topics:
                arn = t["TopicArn"]
                try:
                    attrs = call(sns, "get_topic_attributes", TopicArn=arn)["Attributes"]
                    subs  = attrs.get("SubscriptionsConfirmed","?")
                    name  = attrs.get("DisplayName","—")
                    pol   = "✓" if attrs.get("Policy") else "—"
                    # Check if policy allows public
                    raw_pol = attrs.get("Policy","")
                    tag = "warn" if '"Principal": "*"' in raw_pol else ""
                    self._sns_tree.insert("","end", values=[arn, name, subs, pol], tags=(tag,))
                    if '"Principal": "*"' in raw_pol:
                        self.add_finding("HIGH","SNS/SQS",
                            f"SNS topic allows public subscription: {arn.split(':')[-1]}",
                            "Topic policy has Principal: * — public can subscribe.", arn)
                    self.session.add_loot("sns", arn.split(":")[-1], arn)
                except AWSClientError:
                    self._sns_tree.insert("","end", values=[arn, "—", "?", "—"])
            self.log(f"SNS: {len(topics)} topics.", "ok")
        except AWSClientError as e:
            self.log(f"SNS failed: {e}", "error")

    def _run_sqs(self):
        try:
            sqs    = make_client("sqs", self.session)
            resp   = call(sqs, "list_queues")
            queues = resp.get("QueueUrls", [])
            for item in self._sqs_tree.get_children():
                self._sqs_tree.delete(item)
            attr_keys = [
                "ApproximateNumberOfMessages",
                "ApproximateNumberOfMessagesNotVisible",
                "DelaySeconds", "MessageRetentionPeriod",
                "SqsManagedSseEnabled", "Policy"
            ]
            for url in queues:
                try:
                    attrs = call(sqs, "get_queue_attributes",
                                 QueueUrl=url, AttributeNames=attr_keys)["Attributes"]
                    enc   = attrs.get("SqsManagedSseEnabled","false")
                    pol   = attrs.get("Policy","")
                    tag   = "warn" if '"Principal": "*"' in pol else ""
                    self._sqs_tree.insert("","end", values=[
                        url.split("/")[-1][:60],
                        attrs.get("ApproximateNumberOfMessages","?"),
                        attrs.get("ApproximateNumberOfMessagesNotVisible","?"),
                        attrs.get("DelaySeconds","?"),
                        attrs.get("MessageRetentionPeriod","?"),
                        "✓" if enc=="true" else "✗"], tags=(tag,))
                    if '"Principal": "*"' in pol:
                        self.add_finding("HIGH","SNS/SQS",
                            f"SQS queue has public policy: {url.split('/')[-1]}",
                            "Queue policy allows public access — data may be readable.", url)
                except AWSClientError:
                    self._sqs_tree.insert("","end", values=[url.split("/")[-1][:60],
                                                             "?","?","?","?","?"])
            self.log(f"SQS: {len(queues)} queues.", "ok")
        except AWSClientError as e:
            self.log(f"SQS failed: {e}", "error")


# ══════════════════════════════════════════════════════════════════════════════
# ECS / EKS MODULE
# ══════════════════════════════════════════════════════════════════════════════
class ContainersModule(tk.Frame):
    NAME = "ECS / EKS"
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
        page_header(self, "▸  ECS / EKS", "— Clusters · Services · Tasks · Kubernetes Clusters")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0,8))
        run_btn(btn_row, "▶  ECS Clusters",  self._run_ecs, ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "▶  EKS Clusters",  self._run_eks, ACCENT2).pack(side="left")

        nb = ttk.Notebook(body, style="K.TNotebook")

        t_ecs = tk.Frame(nb, bg=CARD)
        nb.add(t_ecs, text="  ECS CLUSTERS  ")
        ecols = ["Cluster Name", "Status", "Services", "Tasks Running", "Tasks Pending", "Instances"]
        ew    = [200, 80, 80, 110, 110, 80]
        ef, self._ecs_tree = make_table(t_ecs, ecols, ew, 14)
        ef.pack(fill="x", padx=8, pady=8)
        sf, self._ecs_svc_tree = make_table(t_ecs,
            ["Service", "Cluster", "Status", "Desired", "Running", "Launch Type"],
            [220,200,80,70,70,100], 10)
        sf.pack(fill="both", expand=True, padx=8, pady=(0,8))

        t_eks = tk.Frame(nb, bg=CARD)
        nb.add(t_eks, text="  EKS CLUSTERS  ")
        kcols = ["Cluster Name", "Status", "K8s Version", "Endpoint", "Public Access", "Logging"]
        kw    = [160, 80, 100, 250, 100, 200]
        kf, self._eks_tree = make_table(t_eks, kcols, kw, 18)
        kf.pack(fill="both", expand=True, padx=8, pady=8)

        nb.pack(fill="both", expand=True)

    def _run_ecs(self):
        try:
            ecs   = make_client("ecs", self.session)
            arns  = paginate(ecs, "list_clusters", "clusterArns")
            if not arns:
                self.log("ECS: No clusters found.", "info")
                return
            detail = call(ecs, "describe_clusters", clusters=arns[:10],
                          include=["STATISTICS"])["clusters"]
            for item in self._ecs_tree.get_children():
                self._ecs_tree.delete(item)
            for c in detail:
                self._ecs_tree.insert("","end", values=[
                    c.get("clusterName","?"), c.get("status","?"),
                    c.get("activeServicesCount","?"),
                    c.get("runningTasksCount","?"),
                    c.get("pendingTasksCount","?"),
                    c.get("registeredContainerInstancesCount","?")])
                # Get services
                try:
                    svc_arns = paginate(ecs, "list_services", "serviceArns",
                                        cluster=c["clusterArn"])
                    if svc_arns:
                        svcs = call(ecs,"describe_services",
                                    cluster=c["clusterArn"],
                                    services=svc_arns[:10])["services"]
                        for s in svcs:
                            pub = s.get("networkConfiguration",{}).get(
                                "awsvpcConfiguration",{}).get("assignPublicIp","DISABLED")
                            tag = "warn" if pub == "ENABLED" else ""
                            self._ecs_svc_tree.insert("","end", values=[
                                s.get("serviceName","?"), c.get("clusterName","?"),
                                s.get("status","?"), s.get("desiredCount","?"),
                                s.get("runningCount","?"),
                                s.get("launchType","?")], tags=(tag,))
                            if pub == "ENABLED":
                                self.add_finding("MEDIUM","ECS/EKS",
                                    f"ECS service with public IP: {s.get('serviceName')}",
                                    "Service assigns public IPs to tasks — reduce attack surface.",
                                    s.get("serviceArn",""))
                except AWSClientError:
                    pass
            self.log(f"ECS: {len(detail)} clusters.", "ok")
        except AWSClientError as e:
            self.log(f"ECS failed: {e}", "error")

    def _run_eks(self):
        try:
            eks      = make_client("eks", self.session)
            names    = call(eks, "list_clusters")["clusters"]
            for item in self._eks_tree.get_children():
                self._eks_tree.delete(item)
            for name in names:
                try:
                    c   = call(eks, "describe_cluster", name=name)["cluster"]
                    ep  = c.get("endpoint","?")
                    pub = c.get("resourcesVpcConfig",{}).get("endpointPublicAccess", True)
                    logging_types = [
                        t["type"] for t in
                        c.get("logging",{}).get("clusterLogging",[])
                        if t.get("enabled")]
                    tag = "warn" if pub else ""
                    self._eks_tree.insert("","end", values=[
                        name, c.get("status","?"),
                        c.get("version","?"),
                        ep[:50] if ep else "—",
                        "⚠ YES" if pub else "private",
                        ", ".join(logging_types) or "None"], tags=(tag,))
                    if pub:
                        self.add_finding("MEDIUM","ECS/EKS",
                            f"EKS public endpoint enabled: {name}",
                            "Kubernetes API is publicly accessible — restrict to VPC.", name)
                    if not logging_types:
                        self.add_finding("LOW","ECS/EKS",
                            f"EKS cluster logging disabled: {name}",
                            "Enable control plane logging for audit visibility.", name)
                    self.session.add_loot("eks", name, c.get("arn",""))
                except AWSClientError as e:
                    self._eks_tree.insert("","end", values=[name, f"ERR: {e}","","","",""])
            self.log(f"EKS: {len(names)} clusters.", "ok")
        except AWSClientError as e:
            self.log(f"EKS failed: {e}", "error")
