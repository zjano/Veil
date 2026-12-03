import copy
import unittest

from veil_core.config import DEFAULT_CONFIG
from veil_core.redactor import Redactor

KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"


def make_redactor(transport=None, allowlist=None, key=KEY, retry_after_ms=60000):
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["keyFile"] = ""
    config["judge"].update(
        {"enabled": True, "baseUrl": "http://judge.local/v1", "model": "fake", "retryAfterMs": retry_after_ms}
    )
    if allowlist:
        config["allowlist"] = allowlist
    return Redactor(config, transport=transport, key=key)


class RedactorTests(unittest.TestCase):
    def test_rules_and_judge(self):
        calls = []

        def transport(segments):
            calls.append(segments)
            return {
                segment["id"]: ([{"text": "张三", "type": "PERSON"}] if "张三" in segment["text"] else [])
                for segment in segments
            }

        text = "联系 张三，手机 13800138000，服务器 10.1.2.3，邮箱 zhangsan@corp.example.com，密码 P@ssw0rd!"
        result = make_redactor(transport).redact_text(text)

        self.assertEqual(len(calls), 1)
        for raw in ("张三", "13800138000", "10.1.2.3", "zhangsan@", "P@ssw0rd"):
            self.assertNotIn(raw, result["text"])
        self.assertIn("[[PERSON_6bfc2bf8]]", result["text"])
        self.assertIn("[[PHONE_670a9fb8]]", result["text"])
        self.assertIn("[[IPV4_ff8d3919]]", result["text"])
        self.assertIn("[[EMAIL_a83d5f62]]", result["text"])
        self.assertEqual(
            sorted(finding["type"] for finding in result["findings"]),
            ["EMAIL", "IPV4", "PASSWORD", "PERSON", "PHONE"],
        )

    def test_stable_across_instances(self):
        text = "姓名：张三，手机 13800138000"

        def transport(segments):
            return {
                segment["id"]: ([{"text": "张三", "type": "PERSON"}] if "张三" in segment["text"] else [])
                for segment in segments
            }

        first = make_redactor(transport).redact_text(text)
        second = make_redactor(transport).redact_text(text)
        self.assertEqual(first["text"], second["text"])

    def test_works_without_judge_model(self):
        calls = []

        def transport(segments):
            calls.append(segments)
            raise AssertionError("the judge must not be called")

        config = copy.deepcopy(DEFAULT_CONFIG)
        config["judge"].update({"enabled": True, "model": ""})
        redactor = Redactor(config, transport=transport, key=KEY)
        result = redactor.redact_text("手机 13800138000，密码 P@ssw0rd!")
        self.assertIn("[[PHONE_", result["text"])
        self.assertIn("[[PASSWORD_", result["text"])
        self.assertEqual(calls, [])

    def test_idempotent(self):
        def transport(segments):
            return {
                segment["id"]: ([{"text": "张三", "type": "PERSON"}] if "张三" in segment["text"] else [])
                for segment in segments
            }

        redactor = make_redactor(transport)
        first = redactor.redact_text("手机 13800138000，姓名：张三")
        second = redactor.redact_text(first["text"])
        self.assertEqual(second["text"], first["text"])
        self.assertEqual(second["findings"], [])

    def test_code_fences_are_not_judged(self):
        calls = []

        def transport(segments):
            calls.append(segments)
            return {
                segment["id"]: ([{"text": "张三", "type": "PERSON"}] if "张三" in segment["text"] else [])
                for segment in segments
            }

        text = "```\nconst 张三 = 1;\n```\n正文里的 张三"
        result = make_redactor(transport).redact_text(text)
        self.assertIn("const 张三 = 1;", result["text"])
        self.assertIn("正文里的 [[PERSON_6bfc2bf8]]", result["text"])
        self.assertEqual(len(calls[0]), 1)
        self.assertNotIn("const", calls[0][0]["text"])

    def test_judge_failure_falls_back_and_retries(self):
        calls = []

        def transport(segments):
            calls.append(segments)
            raise RuntimeError("connection refused")

        redactor = make_redactor(transport, retry_after_ms=0)
        first = redactor.redact_text("手机 13800138000")
        self.assertIn("[[PHONE_670a9fb8]]", first["text"])
        redactor.redact_text("手机 13800138000")
        self.assertEqual(len(calls), 2)

    def test_custom_rules_from_config(self):
        config = copy.deepcopy(DEFAULT_CONFIG)
        config["judge"]["enabled"] = False
        config["customRules"] = [{"type": "EMPLOYEE_ID", "pattern": r"\bEMP-\d{6}\b"}]
        redactor = Redactor(config, key=KEY)
        result = redactor.redact_text("工号 EMP-123456")
        self.assertIn("[[EMPLOYEE_ID_", result["text"])

    def test_restore_from_memory(self):
        redactor = make_redactor(lambda segments: {})
        result = redactor.redact_text("手机 13800138000")
        token = result["findings"][0]["token"]
        self.assertEqual(redactor.restore(f"已记录 {token}"), "已记录 13800138000")
        self.assertEqual(redactor.restore("[[UNKNOWN_00000000]]"), "[[UNKNOWN_00000000]]")

    def test_restore_disabled(self):
        config = copy.deepcopy(DEFAULT_CONFIG)
        config["judge"]["enabled"] = False
        config["restore"] = {"enabled": False}
        redactor = Redactor(config, key=KEY)
        result = redactor.redact_text("手机 13800138000")
        token = result["findings"][0]["token"]
        self.assertEqual(redactor.restore(token), token)

    def test_allowlist(self):
        result = make_redactor(
            lambda segments: {}, allowlist={"ips": ["10.1.2.3"], "values": ["corp.internal"]}
        ).redact_text("server 10.1.2.3 domain corp.internal")
        self.assertEqual(result["text"], "server 10.1.2.3 domain corp.internal")

    def test_allowlist_names_suppress_judge_spans(self):
        def transport(segments):
            return {
                segment["id"]: ([{"text": "张三", "type": "PERSON"}] if "张三" in segment["text"] else [])
                for segment in segments
            }

        result = make_redactor(transport, allowlist={"names": ["张三"]}).redact_text("联系 张三")
        self.assertEqual(result["text"], "联系 张三")


if __name__ == "__main__":
    unittest.main()
