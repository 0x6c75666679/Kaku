"""
KAKU Module — CLOUDTRAIL
Commands: describe-trails, get-trail-status, get-event-selectors,
          lookup-events (recent activity)
"""
import tkinter as tk
from tkinter import ttk
from core.aws_client import make_client, call, AWSClientError
from ui.theme import (BG, CARD, ACCENT, ACCENT2, MUTED, WARN, CRITICAL,
                      MONO_SM, BOLD,
                      page_header, output_box, write, clear_txt, run_btn, sep,
                      make_table, apply_ttk_style)


class CloudTrailModule(tk.Frame):
    NAME = "CLOUDTRAIL"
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
        page_header(self, "▸  CLOUDTRAIL",
                    "— Trail Status · Event Selectors · Recent Events")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20)

        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill="x", pady=(0, 8))
        run_btn(btn_row, "▶  AUDIT TRAILS",       self._run_trails,  ACCENT).pack(side="left", padx=(0,6))
        run_btn(btn_row, "▶  RECENT EVENTS",      self._run_events,  ACCENT2).pack(side="left", padx=(0,6))

        nb = ttk.Notebook(body, style="K.TNotebook")

        # Trails
        t_trails = tk.Frame(nb, bg=CARD)
        nb.add(t_trails, text="  TRAILS  ")
        tcols = ["Name", "S3 Bucket", "Multi-Region", "Log Validation", "Home Region", "Is Logging"]
        tw    = [180, 220, 100, 110, 120, 90]
        tf, self._trails_tree = make_table(t_trails, tcols, tw, 10)
        tf.pack(fill="x", padx=8, pady=8)

        # Trail detail output
        det_frame, self._trail_out = output_box(t_trails, height=14)
        det_frame.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        write(self._trail_out, "Run 'Audit Trails' to see detailed CloudTrail configuration.\n", "muted")

        # Recent events
        t_events = tk.Frame(nb, bg=CARD)
        nb.add(t_events, text="  RECENT EVENTS  ")
        ecols = ["Time", "Event Name", "Username", "Source IP", "Resource Type", "Resource Name"]
        ew    = [140, 200, 130, 120, 140, 200]
        ef, self._events_tree = make_table(t_events, ecols, ew, 20)
        ef.pack(fill="both", expand=True, padx=8, pady=8)

        nb.pack(fill="both", expand=True)
        self._trails_tree.bind("<<TreeviewSelect>>", self._on_trail_select)
        self._trail_details = {}

    # ── Runners ──────────────────────────────────────────────────────────────
    def _run_trails(self):
        clear_txt(self._trail_out)
        try:
            ct     = make_client("cloudtrail", self.session)
            resp   = call(ct, "describe_trails", includeShadowTrails=False)
            trails = resp.get("trailList", [])

            for item in self._trails_tree.get_children():
                self._trails_tree.delete(item)
            self._trail_details = {}

            if not trails:
                write(self._trail_out, "  ✗  NO CLOUDTRAIL TRAILS FOUND!\n\n", "critical")
                write(self._trail_out, "  AWS API calls are completely unlogged in this account.\n", "warn")
                self.add_finding("CRITICAL", "CLOUDTRAIL",
                    "No CloudTrail trails configured",
                    "All API activity is unlogged — impossible to detect intrusions.", "AWS Account")
                self.log("CloudTrail: NO TRAILS — CRITICAL finding.", "warn")
                return

            for t in trails:
                arn  = t.get("TrailARN","")
                name = t.get("Name","—")
                # Get status
                try:
                    status = call(ct, "get_trail_status", Name=arn)
                    is_logging = status.get("IsLogging", False)
                    latest_err = status.get("LatestDeliveryError","")
                except AWSClientError:
                    is_logging = "?"
                    latest_err = ""

                # Event selectors
                try:
                    evsel = call(ct, "get_event_selectors", TrailName=arn)
                    selectors = evsel.get("EventSelectors", [])
                except AWSClientError:
                    selectors = []

                logval = t.get("LogFileValidationEnabled", False)
                multi  = t.get("IsMultiRegionTrail", False)
                tag    = "" if (is_logging and logval and multi) else "warn"

                self._trails_tree.insert("", "end", values=[
                    name, t.get("S3BucketName","—"),
                    "✓" if multi  else "✗",
                    "✓" if logval else "✗",
                    t.get("HomeRegion","—"),
                    "✓" if is_logging else "✗"], tags=(tag,))

                self._trail_details[name] = {
                    "trail": t, "is_logging": is_logging,
                    "selectors": selectors, "latest_err": latest_err,
                }

                if not multi:
                    self.add_finding("MEDIUM","CLOUDTRAIL",
                        f"Trail '{name}' is not multi-region",
                        "Single-region trails leave other regions unlogged.", name)
                if not logval:
                    self.add_finding("MEDIUM","CLOUDTRAIL",
                        f"Trail '{name}' has log file validation disabled",
                        "Without validation, logs can be tampered with undetected.", name)
                if not is_logging:
                    self.add_finding("HIGH","CLOUDTRAIL",
                        f"Trail '{name}' is NOT logging",
                        "Trail exists but logging is paused — API calls are unrecorded.", name)

            self.log(f"CloudTrail: {len(trails)} trail(s) audited.", "ok")

        except AWSClientError as e:
            write(self._trail_out, f"\n  ✗  ERROR: {e}\n", "error")
            self.log(f"CloudTrail failed: {e}", "error")

    def _on_trail_select(self, event):
        sel = self._trails_tree.selection()
        if not sel:
            return
        name = str(self._trails_tree.item(sel[0])["values"][0])
        info = self._trail_details.get(name, {})
        if not info:
            return
        clear_txt(self._trail_out)
        t = info.get("trail", {})
        write(self._trail_out, f"  Trail           : {name}\n", "head")
        write(self._trail_out, f"  ARN             : {t.get('TrailARN','—')}\n", "muted")
        write(self._trail_out, f"  S3 Bucket       : {t.get('S3BucketName','—')}\n", "data")
        write(self._trail_out, f"  CloudWatch Logs : {t.get('CloudWatchLogsLogGroupArn','Not configured')}\n",
              "ok" if t.get("CloudWatchLogsLogGroupArn") else "warn")
        write(self._trail_out, f"  KMS Key         : {t.get('KMSKeyId','Not encrypted')}\n",
              "ok" if t.get("KMSKeyId") else "warn")
        write(self._trail_out, f"  Is Logging      : {info['is_logging']}\n",
              "ok" if info["is_logging"] else "critical")
        write(self._trail_out, f"  Multi-Region    : {t.get('IsMultiRegionTrail')}\n", "data")
        write(self._trail_out, f"  Log Validation  : {t.get('LogFileValidationEnabled')}\n", "data")
        if info.get("latest_err"):
            write(self._trail_out, f"\n  ⚠ Latest Error  : {info['latest_err']}\n", "warn")
        write(self._trail_out, f"\n  Event Selectors ({len(info['selectors'])}):\n", "subhead")
        for sel_item in info["selectors"]:
            write(self._trail_out, f"    ReadWriteType  : {sel_item.get('ReadWriteType','?')}\n", "data")
            write(self._trail_out, f"    Include Mgmt   : {sel_item.get('IncludeManagementEvents','?')}\n", "data")
            for dr in sel_item.get("DataResources", []):
                write(self._trail_out, f"    Data Resource  : {dr.get('Type')} — {','.join(dr.get('Values',[]))[:60]}\n", "data")

    def _run_events(self):
        try:
            ct   = make_client("cloudtrail", self.session)
            resp = call(ct, "lookup_events", MaxResults=50)
            events = resp.get("Events", [])
            for item in self._events_tree.get_children():
                self._events_tree.delete(item)
            interesting = {"ConsoleLogin","AssumeRole","CreateUser","AttachRolePolicy",
                           "PutBucketPolicy","CreateAccessKey","DeleteTrail","StopLogging"}
            for ev in events:
                name = ev.get("EventName","—")
                resources = ev.get("Resources",[])
                rtype = resources[0].get("ResourceType","—") if resources else "—"
                rname = resources[0].get("ResourceName","—") if resources else "—"
                tag = "warn" if name in interesting else ""
                self._events_tree.insert("","end", values=[
                    str(ev.get("EventTime",""))[:19],
                    name, ev.get("Username","—"),
                    ev.get("CloudTrailEvent","{}")[30:60] if not ev.get("Username") else "—",
                    rtype, rname[:40]], tags=(tag,))
                if name in {"DeleteTrail","StopLogging"}:
                    self.add_finding("CRITICAL","CLOUDTRAIL",
                        f"Suspicious event: {name}",
                        f"User {ev.get('Username','?')} may be covering tracks.", name)
            self.log(f"CloudTrail: {len(events)} recent events retrieved.", "ok")
        except AWSClientError as e:
            self.log(f"CloudTrail events failed: {e}", "error")
