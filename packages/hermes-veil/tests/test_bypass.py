import os
import tempfile
import time
import unittest

from veil_core.bypass import bypass_path, is_bypassed


class BypassTests(unittest.TestCase):
    def test_switch_follows_file_and_env(self):
        with tempfile.TemporaryDirectory() as home:
            env = {"VEIL_HOME": home}
            self.assertFalse(is_bypassed(env), "no file means redaction is on")

            with open(bypass_path(env), "w", encoding="utf-8"):
                pass
            self.assertTrue(is_bypassed(env), "an empty file means bypass indefinitely")

            with open(bypass_path(env), "w", encoding="utf-8") as handle:
                handle.write(str(int(time.time() * 1000) - 1000))
            self.assertFalse(is_bypassed(env), "an expired timestamp restores redaction")

            with open(bypass_path(env), "w", encoding="utf-8") as handle:
                handle.write(str(int(time.time() * 1000) + 60_000))
            self.assertTrue(is_bypassed(env), "a future timestamp keeps bypass active")

            self.assertTrue(is_bypassed({**env, "VEIL_BYPASS": "1"}), "env flag forces bypass")
            self.assertTrue(is_bypassed({**env, "VEIL_BYPASS": "0"}), "file still wins when env is off")


if __name__ == "__main__":
    unittest.main()
