"""Regression checks for the current naming surface and legacy compatibility."""
import os
import unittest
from unittest.mock import patch

from mcp_stdio_server import use_live_stam_tide
from rule_slicer import select_slices


class TestCurrentProjectNames(unittest.TestCase):
    def test_live_backend_setting(self):
        for env, expected in [
            ({}, True),
            ({"ASTHENOS_DRY_LIVE_SAMIA": "1"}, True),
            ({"ASTHENOS_DRY_LIVE_SAMIA": "0"}, False),
            ({"ASTHENOS_DRY_LIVE_STAM_TIDE": "1"}, True),
            ({"ASTHENOS_DRY_LIVE_STAM_TIDE": "0"}, False),
            ({"ASTHENOS_DRY_LIVE_STAM_TIDE": "0", "ASTHENOS_DRY_LIVE_SAMIA": "0"}, False),
            ({"ASTHENOS_DRY_LIVE_STAM_TIDE": "1", "ASTHENOS_DRY_LIVE_SAMIA": "1"}, True),
            ({"ASTHENOS_DRY_LIVE_SAMIA": "unexpected"}, False),
        ]:
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                self.assertEqual(use_live_stam_tide(), expected)
        for current, legacy in [("0", "1"), ("1", "0")]:
            with patch.dict(os.environ, {"ASTHENOS_DRY_LIVE_STAM_TIDE": current,
                                         "ASTHENOS_DRY_LIVE_SAMIA": legacy}, clear=True):
                with self.assertRaisesRegex(ValueError, "Conflicting live STAM/TIDE"):
                    use_live_stam_tide()

    def test_current_and_legacy_rule_triggers(self):
        slices = {"crucible-discipline.md": "", "physics-scripts.md": "",
                  "pkill-discipline.md": ""}
        for target in ["Mantle", "Sigil", "Anvil", "UBELoER", "compiler", "security"]:
            with self.subTest(target=target):
                result, mode = select_slices(slices, target_paths=[target])
                self.assertIn("crucible-discipline.md", result)
                self.assertEqual(mode, "target_matched")
        for target in ["STAM/TIDE", "stam-tide", "stam_tide", "samia"]:
            with self.subTest(target=target):
                result, _ = select_slices(slices, target_paths=[target])
                self.assertIn("physics-scripts.md", result)
        result, mode = select_slices(slices, is_opaque_exec=True)
        self.assertEqual(result, ["crucible-discipline.md", "pkill-discipline.md"])
        self.assertEqual(mode, "opaque_conservative_fallback")


if __name__ == "__main__":
    unittest.main()
