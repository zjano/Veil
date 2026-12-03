import copy
import unittest

from veil_core.config import DEFAULT_CONFIG
from veil_core.redactor import Redactor
from veil_core.request import collect_request_texts, redact_request

KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"


def transport(segments):
    return {
        segment["id"]: ([{"text": "张三", "type": "PERSON"}] if "张三" in segment["text"] else [])
        for segment in segments
    }


def make_redactor():
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["judge"].update({"enabled": True, "baseUrl": "http://judge.local/v1", "model": "fake"})
    return Redactor(config, transport=transport, key=KEY)


class RequestTests(unittest.TestCase):
    def test_chat_request(self):
        request = {
            "model": "deepseek-chat",
            "system": "owner 张三",
            "messages": [
                {"role": "user", "content": "phone 13800138000"},
                {"role": "assistant", "content": [{"type": "text", "text": "ok"}]},
                {"role": "tool", "content": [{"type": "text", "text": "ip 10.1.2.3"}]},
            ],
            "tools": [{"name": "read", "description": "read a file", "parameters": {}}],
            "temperature": 0,
        }
        original = copy.deepcopy(request)
        redacted, findings = redact_request(request, make_redactor())

        self.assertEqual(request, original, "input request must not be mutated")
        self.assertIn("[[PERSON_6bfc2bf8]]", redacted["system"])
        self.assertIn("[[PHONE_670a9fb8]]", redacted["messages"][0]["content"])
        self.assertIn("[[IPV4_ff8d3919]]", redacted["messages"][2]["content"][0]["text"])
        self.assertEqual(redacted["tools"], original["tools"])
        self.assertEqual(redacted["model"], "deepseek-chat")
        self.assertTrue(findings)

    def test_responses_request(self):
        request = {
            "model": "gpt-5",
            "instructions": "owner 张三",
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "张三 here"}]},
                {"type": "function_call_output", "call_id": "c1", "output": "ip 10.1.2.3"},
            ],
        }
        redacted, findings = redact_request(request, make_redactor())
        self.assertIn("[[PERSON_6bfc2bf8]]", redacted["instructions"])
        self.assertIn("[[PERSON_6bfc2bf8]]", redacted["input"][0]["content"][0]["text"])
        self.assertIn("[[IPV4_ff8d3919]]", redacted["input"][1]["output"])
        self.assertTrue(findings)

    def test_collect_prefers_newest_messages(self):
        request = {
            "messages": [
                {"role": "user", "content": "old"},
                {"role": "user", "content": "new"},
            ]
        }
        self.assertEqual(collect_request_texts(request)[:2], ["new", "old"])

    def test_non_text_fields_untouched(self):
        request = {
            "messages": [
                {
                    "role": "assistant",
                    "content": [
                        {"type": "tool_use", "id": "t1", "name": "read", "input": {"path": "/home/zhangsan"}}
                    ],
                }
            ]
        }
        redacted, findings = redact_request(request, make_redactor())
        self.assertEqual(findings, [])
        self.assertEqual(redacted, request)


if __name__ == "__main__":
    unittest.main()
