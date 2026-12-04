import unittest

from veil_core.detectors import (
    COMMON_TLDS,
    compile_custom_rules,
    find_pii,
    id_card_valid,
    looks_like_domain,
    luhn_valid,
)


def found(text, options=None):
    return [(span["type"], span["value"]) for span in find_pii(text, options)]


class DetectorTests(unittest.TestCase):
    def test_ip_addresses(self):
        self.assertEqual(
            found("服务器 10.1.2.3 与 2001:db8::1"),
            [("IPV4", "10.1.2.3"), ("IPV6", "2001:db8::1")],
        )
        self.assertEqual(found("listen on 0.0.0.0"), [])
        self.assertEqual(found("loopback 127.0.0.1 ::1"), [])

    def test_domains_and_files(self):
        self.assertEqual(found("访问 https://api.corp.example.com/v1"), [("DOMAIN", "api.corp.example.com")])
        self.assertEqual(found("访问 https://yyy.aaa.wang/path"), [("DOMAIN", "yyy.aaa.wang")])
        self.assertEqual(found("打开 README.md、node.js、script.py、package.json"), [])
        self.assertTrue(looks_like_domain("corp.internal", COMMON_TLDS))
        self.assertFalse(looks_like_domain("script.py", COMMON_TLDS))

    def test_email_wins_over_domain(self):
        self.assertEqual(found("邮箱 zhangsan@corp.example.com"), [("EMAIL", "zhangsan@corp.example.com")])

    def test_url_query_credentials(self):
        self.assertEqual(
            found("username=zhang.san&password=P@ssw0rd!"),
            [("USERNAME", "zhang.san"), ("PASSWORD", "P@ssw0rd!")],
        )

    def test_phones(self):
        self.assertEqual(
            found("手机 13800138000，座机 010-12345678"),
            [("PHONE", "13800138000"), ("PHONE", "010-12345678")],
        )
        self.assertEqual(found("版本 v1.2.3 日期 2026-12-03"), [])
        self.assertEqual(found("日志 2026-12-03 18:24:35,078 INFO"), [])
        self.assertEqual(found("2026/12/03 18:24 发布"), [])
        self.assertEqual(found("2026.12.03 18:24 发布"), [])

    def test_wallets(self):
        valid = [
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7",
            "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "LdP8Qox1VAhCzLJNqrr74YovaWYyNBUWvL",
            "DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L",
            "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
            "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
            "addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3x",
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "cosmos1m9l358xunhhwds0568za49mzhvuxx9ux8xafx2",
            "alice.near",
        ]
        for address in valid:
            with self.subTest(address=address):
                self.assertEqual(found(address), [("WALLET", address)])

        solana = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
        self.assertEqual(found(f"sol: {solana}"), [("WALLET", solana)])
        self.assertEqual(found(solana), [], "bare solana addresses are too ambiguous")
        self.assertEqual(found("0x" + "a" * 64), [])
        self.assertEqual(found("3" + "a" * 39), [])
        self.assertNotIn(
            "WALLET", [kind for kind, _ in found("550e8400-e29b-41d4-a716-446655440000")]
        )

    def test_cloud_access_keys(self):
        ak = "LTAI5tAbCdEfGhIjKlMn"
        sk = "Xk9mQ2pR7sT4vW8yZ1bN6cL3dF5gH0jK"
        secret_id = "AKID" + "z8krbsJ5yKBZQpn74WFkmLPx3EXAMPLE"
        cases = [
            (f'ak = "{ak}"', "API_KEY", ak),
            (f'sk = "{sk}"', "SECRET", sk),
            (f'accessKeyId = "{ak}"', "API_KEY", ak),
            (f'accessKeySecret = "{sk}"', "SECRET", sk),
            (f'accessKey = "{sk}"', "SECRET", sk),
            (f'access_key_id = "{ak}"', "API_KEY", ak),
            (f'access_key_secret = "{sk}"', "SECRET", sk),
            (f'secretKey = "{sk}"', "SECRET", sk),
            (f'secret_key = "{sk}"', "SECRET", sk),
            ('SecretId = "' + secret_id + '"', "API_KEY", secret_id),
            (f'SecretKey = "{sk}"', "SECRET", sk),
            (f'"sk": "{sk}"', "SECRET", sk),
            ("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "API_KEY", "AKIAIOSFODNN7EXAMPLE"),
            ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "SECRET", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        ]
        for text, kind, value in cases:
            self.assertEqual(found(text), [(kind, value)], text)

    def test_key_values(self):
        self.assertEqual(found('password = "P@ssw0rd!"'), [("PASSWORD", "P@ssw0rd!")])
        self.assertEqual(found("密码 P@ssw0rd!"), [("PASSWORD", "P@ssw0rd!")])
        self.assertEqual(found("DB_PASSWORD=abc123"), [("PASSWORD", "abc123")])
        self.assertEqual(found("DB_USER=app_user"), [("USERNAME", "app_user")])
        self.assertEqual(found("api_key: sk-live-123456"), [("SECRET", "sk-live-123456")])
        self.assertEqual(found("username: zhang.san"), [("USERNAME", "zhang.san")])
        self.assertEqual(found("姓名：张三"), [("PERSON", "张三")])
        self.assertEqual(found("password: ${DB_PASSWORD}"), [])

    def test_credentials(self):
        self.assertEqual(found("key sk-1234567890abcdefghij"), [("API_KEY", "sk-1234567890abcdefghij")])
        self.assertEqual(
            found("Authorization: Bearer abcdefghijklmnopqrstuvwxyz"),
            [("API_KEY", "abcdefghijklmnopqrstuvwxyz")],
        )
        self.assertEqual(
            found("redis://default:s3cret@redis.internal:6379"),
            [("CREDENTIAL", "default:s3cret"), ("DOMAIN", "redis.internal")],
        )

    def test_checksums(self):
        self.assertTrue(luhn_valid("4111111111111111"))
        self.assertFalse(luhn_valid("4111111111111112"))
        self.assertTrue(id_card_valid("11010519491231002X"))
        self.assertFalse(id_card_valid("110105194912310021"))

    def test_allowlist(self):
        self.assertEqual(found("server 10.1.2.3", {"allowlist": {"ips": ["10.1.2.3"]}}), [])
        self.assertEqual(found("api.corp.internal", {"allowlist": {"domains": ["corp.internal"]}}), [])
        self.assertEqual(found("姓名：张三", {"allowlist": {"names": ["张三"]}}), [])

    def test_disable_type(self):
        self.assertEqual(found("服务器 10.1.2.3", {"types": {"IPV4": False}}), [])

    def test_custom_rules(self):
        custom_rules = compile_custom_rules(
            [
                {"type": "EMPLOYEE_ID", "pattern": r"\bEMP-\d{6}\b"},
                {"type": "PATH_USER", "pattern": r"/home/([^/]+)/", "group": 1},
                {"type": "BROKEN", "pattern": "("},
            ]
        )
        self.assertEqual(len(custom_rules), 2)
        self.assertEqual(
            found("工号 EMP-123456", {"customRules": custom_rules}), [("EMPLOYEE_ID", "EMP-123456")]
        )
        self.assertEqual(
            found("/home/zhangsan/.ssh", {"customRules": custom_rules}), [("PATH_USER", "zhangsan")]
        )


if __name__ == "__main__":
    unittest.main()
