"""
Unit tests for core.session — multi-profile Session class.
Run: python tests/run_tests.py  or  python -m pytest tests/ -v
"""
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

FAKE_FILE = "/tmp/_kaku_test_profiles.json"


class TestRandId(unittest.TestCase):
    def test_default_length(self):
        from core.session import _rand_id
        self.assertEqual(len(_rand_id()), 6)

    def test_custom_length(self):
        from core.session import _rand_id
        self.assertEqual(len(_rand_id(12)), 12)

    def test_alphanumeric(self):
        from core.session import _rand_id
        result = _rand_id(50)
        self.assertTrue(result.isalnum())

    def test_randomness(self):
        from core.session import _rand_id
        ids = {_rand_id() for _ in range(20)}
        self.assertGreater(len(ids), 1)


@patch("core.session.PROFILES_FILE", FAKE_FILE)
class TestSessionDefaults(unittest.TestCase):
    def setUp(self):
        if os.path.exists(FAKE_FILE):
            os.remove(FAKE_FILE)

    def _make(self):
        from core.session import Session
        return Session()

    def test_default_profile_exists(self):
        s = self._make()
        self.assertIn("default", s.profile_names)

    def test_active_is_default(self):
        s = self._make()
        self.assertEqual(s.active_profile_name, "default")

    def test_region_default(self):
        s = self._make()
        self.assertEqual(s.region, "us-east-1")

    def test_findings_empty(self):
        s = self._make()
        self.assertEqual(s.findings, [])

    def test_loot_empty(self):
        s = self._make()
        self.assertEqual(s.loot, {})

    def test_modules_run_zero(self):
        s = self._make()
        self.assertEqual(s.modules_run, 0)

    def test_access_key_empty(self):
        s = self._make()
        self.assertEqual(s.access_key, "")


@patch("core.session.PROFILES_FILE", FAKE_FILE)
class TestProfileManagement(unittest.TestCase):
    def setUp(self):
        if os.path.exists(FAKE_FILE):
            os.remove(FAKE_FILE)

    def _make(self):
        from core.session import Session
        return Session()

    def test_create_profile(self):
        s = self._make()
        s.create_profile("admin")
        self.assertIn("admin", s.profile_names)
        self.assertEqual(s.active_profile_name, "admin")

    def test_create_duplicate_raises(self):
        s = self._make()
        with self.assertRaises(ValueError):
            s.create_profile("default")

    def test_create_empty_name_raises(self):
        s = self._make()
        with self.assertRaises(ValueError):
            s.create_profile("   ")

    def test_switch_profile(self):
        s = self._make()
        s.create_profile("user2")
        s.switch_profile("default")
        self.assertEqual(s.active_profile_name, "default")

    def test_switch_nonexistent_raises(self):
        s = self._make()
        with self.assertRaises(KeyError):
            s.switch_profile("ghost")

    def test_rename_profile(self):
        s = self._make()
        s.rename_profile("default", "renamed")
        self.assertIn("renamed", s.profile_names)
        self.assertNotIn("default", s.profile_names)
        self.assertEqual(s.active_profile_name, "renamed")

    def test_delete_profile(self):
        s = self._make()
        s.create_profile("temp")
        s.switch_profile("default")
        s.delete_profile("temp")
        self.assertNotIn("temp", s.profile_names)

    def test_delete_last_profile_raises(self):
        s = self._make()
        with self.assertRaises(ValueError):
            s.delete_profile("default")

    def test_duplicate_profile(self):
        s = self._make()
        s.data["access_key"] = "AKIA123"
        s.duplicate_profile("default", "clone")
        s.switch_profile("clone")
        self.assertEqual(s.access_key, "AKIA123")
        self.assertEqual(s.findings, [])  # findings not copied

    def test_profiles_isolated_findings(self):
        s = self._make()
        s.add_finding("HIGH", "iam", "Test", "detail")
        s.create_profile("other")
        # Other profile should have no findings
        self.assertEqual(s.findings, [])

    def test_profiles_isolated_loot(self):
        s = self._make()
        s.switch_profile("default")
        s.add_loot("s3", "bucket1", "public")
        s.create_profile("other2")
        self.assertEqual(s.loot, {})

    def test_list_multiple_profiles(self):
        s = self._make()
        s.create_profile("p1")
        s.create_profile("p2")
        self.assertGreaterEqual(len(s.profile_names), 3)


@patch("core.session.PROFILES_FILE", FAKE_FILE)
class TestFindings(unittest.TestCase):
    def setUp(self):
        if os.path.exists(FAKE_FILE):
            os.remove(FAKE_FILE)

    def _make(self):
        from core.session import Session
        return Session()

    def test_add_finding_returns_dict(self):
        s = self._make()
        f = s.add_finding("HIGH", "iam", "Test", "detail")
        self.assertIsInstance(f, dict)

    def test_severity_uppercased(self):
        s = self._make()
        f = s.add_finding("high", "iam", "Test", "detail")
        self.assertEqual(f["severity"], "HIGH")

    def test_finding_has_required_keys(self):
        s = self._make()
        f = s.add_finding("CRITICAL", "s3", "Bucket", "desc", "arn:aws:s3:::test")
        for k in ("id", "ts", "severity", "module", "title", "detail", "resource", "profile"):
            self.assertIn(k, f)

    def test_finding_profile_tagged(self):
        s = self._make()
        f = s.add_finding("LOW", "ec2", "Title", "detail")
        self.assertEqual(f["profile"], "default")

    def test_findings_accumulate(self):
        s = self._make()
        s.add_finding("HIGH", "m", "t1", "d")
        s.add_finding("LOW",  "m", "t2", "d")
        self.assertEqual(len(s.findings), 2)

    def test_clear_findings(self):
        s = self._make()
        s.add_finding("HIGH", "m", "t", "d")
        s.clear_findings()
        self.assertEqual(s.findings, [])


@patch("core.session.PROFILES_FILE", FAKE_FILE)
class TestLoot(unittest.TestCase):
    def setUp(self):
        if os.path.exists(FAKE_FILE):
            os.remove(FAKE_FILE)

    def _make(self):
        from core.session import Session
        return Session()

    def test_add_loot(self):
        s = self._make()
        s.add_loot("s3", "bucket", "public")
        self.assertIn("s3", s.loot)

    def test_clear_loot(self):
        s = self._make()
        s.add_loot("s3", "bucket", "public")
        s.clear_loot()
        self.assertEqual(s.loot, {})


@patch("core.session.PROFILES_FILE", FAKE_FILE)
class TestModulesRun(unittest.TestCase):
    def setUp(self):
        if os.path.exists(FAKE_FILE):
            os.remove(FAKE_FILE)

    def _make(self):
        from core.session import Session
        return Session()

    def test_initial_zero(self):
        s = self._make()
        self.assertEqual(s.modules_run, 0)

    def test_increment(self):
        s = self._make()
        n = s.increment_modules_run()
        self.assertEqual(n, 1)

    def test_reset(self):
        s = self._make()
        s.increment_modules_run()
        s.reset_modules_run()
        self.assertEqual(s.modules_run, 0)

    def test_isolated_per_profile(self):
        s = self._make()
        s.increment_modules_run()
        s.create_profile("new")
        self.assertEqual(s.modules_run, 0)  # new profile starts at 0


@patch("core.session.PROFILES_FILE", FAKE_FILE)
class TestPersistence(unittest.TestCase):
    def setUp(self):
        if os.path.exists(FAKE_FILE):
            os.remove(FAKE_FILE)

    def _make(self):
        from core.session import Session
        return Session()

    def test_save_creates_file(self):
        s = self._make()
        s.save()
        self.assertTrue(os.path.exists(FAKE_FILE))

    def test_profiles_persist(self):
        s = self._make()
        s.create_profile("persisted")
        s2 = self._make()
        self.assertIn("persisted", s2.profile_names)

    def test_active_profile_persists(self):
        s = self._make()
        s.create_profile("active_one")
        # active_one is now active
        s2 = self._make()
        self.assertEqual(s2.active_profile_name, "active_one")

    def test_findings_persist_per_profile(self):
        s = self._make()
        s.add_finding("HIGH", "m", "t", "d")
        s2 = self._make()
        self.assertEqual(len(s2.findings), 1)

    def test_corrupt_file_handled(self):
        with open(FAKE_FILE, "w") as f:
            f.write("{{{invalid json")
        s = self._make()
        self.assertIn("default", s.profile_names)


if __name__ == "__main__":
    unittest.main()
