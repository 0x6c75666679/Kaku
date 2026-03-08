#!/usr/bin/env python3
"""
KAKU — Test runner
Usage: python tests/run_tests.py
"""
import unittest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

loader = unittest.TestLoader()
suite  = loader.discover(start_dir=os.path.dirname(__file__), pattern="test_*.py")
runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
result = runner.run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
