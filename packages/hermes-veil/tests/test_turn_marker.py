import unittest

from veil_core.request import strip_turn_marker

ADDRESS = "0x52908400098527886E0F7030069857D2E4169EE7"


class TurnMarkerTests(unittest.TestCase):
    def test_marker_on_latest_user_text(self):
        request = {
            "messages": [
                {"role": "user", "content": f"older {ADDRESS}"},
                {"role": "assistant", "content": "ok"},
                {"role": "user", "content": f"!!! inspect {ADDRESS}"},
            ]
        }
        stripped, original, clean = strip_turn_marker(request)
        self.assertEqual(original, f"!!! inspect {ADDRESS}")
        self.assertEqual(clean, f"inspect {ADDRESS}")
        self.assertEqual(stripped["messages"][2]["content"], f"inspect {ADDRESS}")
        self.assertEqual(request["messages"][2]["content"], f"!!! inspect {ADDRESS}")

    def test_marker_in_content_block(self):
        request = {
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "!!! hello"}]},
            ]
        }
        stripped, original, clean = strip_turn_marker(request)
        self.assertEqual(original, "!!! hello")
        self.assertEqual(clean, "hello")
        self.assertEqual(stripped["messages"][0]["content"][0]["text"], "hello")

    def test_tool_result_block_cannot_enable_bypass(self):
        request = {
            "messages": [
                {"role": "user", "content": [{"type": "tool_result", "content": "!!! tool output"}]},
            ]
        }
        self.assertEqual(strip_turn_marker(request), (request, None, None))

    def test_stale_marker_does_not_leak_into_next_turn(self):
        request = {
            "messages": [
                {"role": "user", "content": "!!! old"},
                {"role": "assistant", "content": "done"},
                {"role": "user", "content": "new question"},
            ]
        }
        self.assertEqual(strip_turn_marker(request), (request, None, None))

    def test_tool_result_only_message_keeps_turn_marker(self):
        request = {
            "messages": [
                {"role": "user", "content": "!!! inspect"},
                {"role": "assistant", "content": "calling tool"},
                {"role": "user", "content": [{"type": "tool_result", "content": "output"}]},
            ]
        }
        _, original, clean = strip_turn_marker(request)
        self.assertEqual(original, "!!! inspect")
        self.assertEqual(clean, "inspect")


if __name__ == "__main__":
    unittest.main()
