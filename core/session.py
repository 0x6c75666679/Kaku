"""
KAKU — Session / Profile Manager
Manages multiple named AWS credential profiles, each with isolated
findings, loot, notes, and module history.

Storage: ~/.kaku_profiles.json
"""
import json
import os
import string
import random
from datetime import datetime

PROFILES_FILE = os.path.expanduser("~/.kaku_profiles.json")

def _rand_id(n: int = 6) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))

def _blank_profile() -> dict:
    return {
        "region":        "us-east-1",
        "access_key":    "",
        "secret_key":    "",
        "session_token": "",
        "account_id":    "",
        "arn":           "",
        "profile_name":  "",
        "findings":      [],
        "loot":          {},
        "history":       [],
        "notes":         "",
        "modules_run":   0,
    }

class Session:
    """Manages named credential profiles with fully isolated data per profile."""

    def __init__(self):
        self._profiles: dict = {"default": _blank_profile()}
        self._active: str = "default"
        self.load()

    # ── Persistence ───────────────────────────────────────────────────────
    def load(self) -> None:
        if not os.path.exists(PROFILES_FILE):
            return
        try:
            with open(PROFILES_FILE) as f:
                saved = json.load(f)
            if "profiles" in saved:
                for name, data in saved["profiles"].items():
                    base = _blank_profile()
                    base.update(data)
                    self._profiles[name] = base
            if "active" in saved and saved["active"] in self._profiles:
                self._active = saved["active"]
        except (json.JSONDecodeError, OSError, KeyError):
            pass

    def save(self) -> None:
        try:
            with open(PROFILES_FILE, "w") as f:
                json.dump({"active": self._active, "profiles": self._profiles},
                          f, indent=2, default=str)
        except OSError:
            pass

    # ── Profile management ────────────────────────────────────────────────
    @property
    def profile_names(self) -> list:
        return list(self._profiles.keys())

    @property
    def active_profile_name(self) -> str:
        return self._active

    @property
    def data(self) -> dict:
        return self._profiles[self._active]

    def switch_profile(self, name: str) -> None:
        if name not in self._profiles:
            raise KeyError(f"Profile '{name}' does not exist.")
        self._active = name
        self.save()

    def create_profile(self, name: str) -> None:
        name = name.strip()
        if not name:
            raise ValueError("Profile name cannot be empty.")
        if name in self._profiles:
            raise ValueError(f"Profile '{name}' already exists.")
        self._profiles[name] = _blank_profile()
        self._active = name
        self.save()

    def rename_profile(self, old_name: str, new_name: str) -> None:
        new_name = new_name.strip()
        if old_name not in self._profiles:
            raise KeyError(f"Profile '{old_name}' does not exist.")
        if new_name in self._profiles:
            raise ValueError(f"Profile '{new_name}' already exists.")
        self._profiles[new_name] = self._profiles.pop(old_name)
        if self._active == old_name:
            self._active = new_name
        self.save()

    def delete_profile(self, name: str) -> None:
        if name not in self._profiles:
            raise KeyError(f"Profile '{name}' does not exist.")
        if len(self._profiles) == 1:
            raise ValueError("Cannot delete the last profile.")
        del self._profiles[name]
        if self._active == name:
            self._active = next(iter(self._profiles))
        self.save()

    def duplicate_profile(self, source: str, new_name: str) -> None:
        if source not in self._profiles:
            raise KeyError(f"Profile '{source}' does not exist.")
        new_name = new_name.strip()
        if new_name in self._profiles:
            raise ValueError(f"Profile '{new_name}' already exists.")
        src = self._profiles[source]
        p = _blank_profile()
        for k in ("region", "access_key", "secret_key", "session_token",
                  "account_id", "arn", "profile_name"):
            p[k] = src.get(k, "")
        self._profiles[new_name] = p
        self._active = new_name
        self.save()

    # ── Credentials ───────────────────────────────────────────────────────
    def clear_credentials(self) -> None:
        for k in ("access_key", "secret_key", "session_token", "account_id", "arn"):
            self.data[k] = ""
        self.save()

    def clear(self) -> None:
        self.clear_credentials()

    # ── Findings ──────────────────────────────────────────────────────────
    def add_finding(self, severity: str, module: str, title: str,
                    detail: str, resource: str = "") -> dict:
        finding = {
            "id":       _rand_id(6),
            "ts":       datetime.now().isoformat(),
            "severity": severity.upper(),
            "module":   module,
            "title":    title,
            "detail":   detail,
            "resource": resource,
            "profile":  self._active,
        }
        self.data["findings"].append(finding)
        self.save()
        return finding

    def clear_findings(self) -> None:
        self.data["findings"] = []
        self.save()

    # ── Loot ──────────────────────────────────────────────────────────────
    def add_loot(self, category: str, key: str, value) -> None:
        if category not in self.data["loot"]:
            self.data["loot"][category] = {}
        self.data["loot"][category][key] = value
        self.save()

    def clear_loot(self) -> None:
        self.data["loot"] = {}
        self.save()

    # ── Module counter ────────────────────────────────────────────────────
    def increment_modules_run(self) -> int:
        self.data["modules_run"] = self.data.get("modules_run", 0) + 1
        self.save()
        return self.data["modules_run"]

    def reset_modules_run(self) -> None:
        self.data["modules_run"] = 0
        self.save()

    # ── History ───────────────────────────────────────────────────────────
    def log(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.data["history"].append(f"[{ts}] {msg}")
        if len(self.data["history"]) > 1000:
            self.data["history"] = self.data["history"][-1000:]

    # ── Properties (active profile) ───────────────────────────────────────
    @property
    def region(self) -> str:
        return self.data.get("region", "us-east-1")

    @property
    def access_key(self) -> str:
        return self.data.get("access_key", "")

    @property
    def secret_key(self) -> str:
        return self.data.get("secret_key", "")

    @property
    def session_token(self) -> str:
        return self.data.get("session_token", "")

    @property
    def findings(self) -> list:
        return self.data.get("findings", [])

    @property
    def loot(self) -> dict:
        return self.data.get("loot", {})

    @property
    def modules_run(self) -> int:
        return self.data.get("modules_run", 0)
