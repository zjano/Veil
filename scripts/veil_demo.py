"""Run a batch of messages through Veil and emit a four-column result table.

The judge is a deterministic demo transport: it flags a fixed set of names and
addresses, so the table can show the model-evaluation path without calling a
real provider. Rule hits are real; the AI reply is a simulated template.
"""

import copy
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packages" / "hermes-veil"))

from veil_core.config import DEFAULT_CONFIG  # noqa: E402
from veil_core.redactor import Redactor  # noqa: E402

KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
NAMES = ["张三", "李四", "王五", "赵六"]
ADDRESSES = ["北京市朝阳区建国路1号", "上海市浦东新区世纪大道100号"]

CASES = [
    {
        "name": "普通消息",
        "text": "联系人张三，手机13800138000，服务器10.1.2.3，域名api.corp.internal，邮箱zhangsan@corp.example.com",
    },
    {
        "name": "URL 查询参数",
        "text": "username=zhang.san&password=P@ssw0rd!&token=sk-live-1234567890abcdef",
    },
    {
        "name": ".env 配置",
        "text": "DB_HOST=db.corp.internal\nDB_USER=app_user\nDB_PASSWORD=S3cr3t!Pass\nAPI_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz",
    },
    {
        "name": "YAML 配置",
        "text": "server:\n  host: 10.0.0.5\n  domain: internal.corp.local\ncredentials:\n  username: admin\n  password: \"P@ssw0rd!\"",
    },
    {
        "name": "JSON 配置",
        "text": '{"name":"李四","phone":"13900139000","id_card":"11010519491231002X","ip":"192.168.1.10"}',
    },
    {
        "name": "数据库连接串",
        "text": "postgres://app_user:S3cr3t@db.corp.internal:5432/prod",
    },
    {
        "name": "不规则散文",
        "text": "我是王五，住在北京市朝阳区建国路1号，账号 wangwu_01，身份证 11010519491231002X",
    },
    {
        "name": "各类密钥",
        "text": "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U; AWS AKIAIOSFODNN7EXAMPLE; GitHub ghp_1234567890abcdefghijklmnopqrstuvwxyz",
    },
    {
        "name": "不应误报",
        "text": "版本 v1.2.3，日期 2026-12-03，电话 010-12345678，文件 script.py",
    },
    {
        "name": "自定义规则",
        "text": "工号 EMP-123456，项目 PRJ-A1B2C3，部署目录 /home/zhangsan/app",
    },
    {
        "name": "姓名/地址/手机 KV",
        "text": "姓名：赵六，电话：13700137000，地址：上海市浦东新区世纪大道100号",
    },
    {
        "name": "域名/IPv6/回环",
        "text": "访问 https://api.corp.internal/v1，备用 2001:db8::1，本机 127.0.0.1",
    },
]


def demo_transport(segments):
    result = {}
    for segment in segments:
        spans = []
        text = segment["text"]
        spans.extend({"text": name, "type": "PERSON"} for name in NAMES if name in text)
        spans.extend({"text": address, "type": "ADDRESS"} for address in ADDRESSES if address in text)
        result[segment["id"]] = spans
    return result


def build_redactor():
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["judge"].update(
        {"enabled": True, "baseUrl": "http://demo.local/v1", "model": "demo", "retryAfterMs": 0}
    )
    config["customRules"] = [
        {"type": "EMPLOYEE_ID", "pattern": r"\bEMP-\d{6}\b"},
        {"type": "PROJECT_CODE", "pattern": r"PRJ-[A-Z0-9]{6}"},
        {"type": "PATH_USER", "pattern": r"/home/([^/\s]+)/", "group": 1},
    ]
    return Redactor(config, transport=demo_transport, key=KEY)


def escape_cell(text):
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", "<br>")


def make_reply(result):
    if not result["findings"]:
        return "未发现需要脱敏的内容。"
    tokens = "、".join(finding["token"] for finding in result["findings"][:3])
    return f"已收到并处理：{tokens}。其余内容保持不变。"


def main():
    redactor = build_redactor()
    rows = []
    summary = []
    for case in CASES:
        text = case["text"]
        rule_spans = redactor.rules(text)
        result = redactor.redact_text(text)
        reply = make_reply(result)
        restored = redactor.restore(reply)
        restored_input = redactor.restore(result["text"])
        types = Counter(finding["type"] for finding in result["findings"])
        rows.append(
            (
                case["name"],
                escape_cell(text),
                escape_cell(result["text"]),
                escape_cell(reply),
                escape_cell(restored),
            )
        )
        summary.append(
            (
                case["name"],
                len(rule_spans),
                len(result["findings"]),
                ", ".join(f"{name}×{count}" for name, count in sorted(types.items())) or "—",
                "是" if restored_input == text else "否",
            )
        )

    lines = [
        "# Veil 脱敏测试结果",
        "",
        "规则层为真实规则；评定层使用确定性的模拟评审（固定姓名/地址集合），AI 返回为模拟模板。",
        "占位符哈希由固定测试密钥生成。",
        "",
        "## 四列结果",
        "",
        "| 场景 | 输入消息 | 脱敏后的消息 | AI 返回的消息 | 还原后的消息 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")

    lines += [
        "",
        "## 命中统计",
        "",
        "| 场景 | 规则候选 | 最终命中 | 命中类型 | 完整还原 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in summary:
        lines.append("| " + " | ".join(str(item) for item in row) + " |")

    output = "\n".join(lines) + "\n"
    target = REPO / "TEST_RESULTS.md"
    target.write_text(output, encoding="utf-8")
    print(output)
    print(f"[ok] wrote {target}", file=sys.stderr)


if __name__ == "__main__":
    main()
