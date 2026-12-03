# Veil 脱敏测试结果

规则层为真实规则；评定层使用确定性的模拟评审（固定姓名/地址集合），AI 返回为模拟模板。
占位符哈希由固定测试密钥生成。

## 四列结果

| 场景 | 输入消息 | 脱敏后的消息 | AI 返回的消息 | 还原后的消息 |
| --- | --- | --- | --- | --- |
| 普通消息 | 联系人张三，手机13800138000，服务器10.1.2.3，域名api.corp.internal，邮箱zhangsan@corp.example.com | 联系人[[PERSON_6bfc2bf8]]，手机[[PHONE_670a9fb8]]，服务器[[IPV4_ff8d3919]]，域名[[DOMAIN_bda29c37]]，邮箱[[EMAIL_a83d5f62]] | 已收到并处理：[[PERSON_6bfc2bf8]]、[[PHONE_670a9fb8]]、[[IPV4_ff8d3919]]。其余内容保持不变。 | 已收到并处理：张三、13800138000、10.1.2.3。其余内容保持不变。 |
| URL 查询参数 | username=zhang.san&password=P@ssw0rd!&token=sk-live-1234567890abcdef | username=[[USERNAME_3de4adf7]]&password=[[PASSWORD_b5e339a2]]&token=[[API_KEY_081b3178]] | 已收到并处理：[[USERNAME_3de4adf7]]、[[PASSWORD_b5e339a2]]、[[API_KEY_081b3178]]。其余内容保持不变。 | 已收到并处理：zhang.san、P@ssw0rd!、sk-live-1234567890abcdef。其余内容保持不变。 |
| .env 配置 | DB_HOST=db.corp.internal<br>DB_USER=app_user<br>DB_PASSWORD=S3cr3t!Pass<br>API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz | DB_HOST=[[DOMAIN_e21cde3a]]<br>DB_USER=[[USERNAME_3352fd92]]<br>DB_PASSWORD=[[PASSWORD_9a9f6746]]<br>API_KEY=[[API_KEY_ffd089e9]] | 已收到并处理：[[DOMAIN_e21cde3a]]、[[USERNAME_3352fd92]]、[[PASSWORD_9a9f6746]]。其余内容保持不变。 | 已收到并处理：db.corp.internal、app_user、S3cr3t!Pass。其余内容保持不变。 |
| YAML 配置 | server:<br>  host: 10.0.0.5<br>  domain: internal.corp.local<br>credentials:<br>  username: admin<br>  password: "P@ssw0rd!" | server:<br>  host: [[IPV4_11741165]]<br>  domain: [[DOMAIN_a9e02ac2]]<br>credentials:<br>  username: [[USERNAME_327b873e]]<br>  password: "[[PASSWORD_b5e339a2]]" | 已收到并处理：[[IPV4_11741165]]、[[DOMAIN_a9e02ac2]]、[[USERNAME_327b873e]]。其余内容保持不变。 | 已收到并处理：10.0.0.5、internal.corp.local、admin。其余内容保持不变。 |
| JSON 配置 | {"name":"李四","phone":"13900139000","id_card":"11010519491231002X","ip":"192.168.1.10"} | {"name":"[[PERSON_212e26e0]]","phone":"[[PHONE_5b1492c6]]","id_card":"[[ID_CARD_913c82f3]]","ip":"[[IPV4_177106bd]]"} | 已收到并处理：[[PERSON_212e26e0]]、[[PHONE_5b1492c6]]、[[ID_CARD_913c82f3]]。其余内容保持不变。 | 已收到并处理：李四、13900139000、11010519491231002X。其余内容保持不变。 |
| 数据库连接串 | postgres://app_user:S3cr3t@db.corp.internal:5432/prod | postgres://[[CREDENTIAL_2f3caf0d]]@[[DOMAIN_e21cde3a]]:5432/prod | 已收到并处理：[[CREDENTIAL_2f3caf0d]]、[[DOMAIN_e21cde3a]]。其余内容保持不变。 | 已收到并处理：app_user:S3cr3t、db.corp.internal。其余内容保持不变。 |
| 不规则散文 | 我是王五，住在北京市朝阳区建国路1号，账号 wangwu_01，身份证 11010519491231002X | 我是[[PERSON_b77a8bd8]]，住在[[ADDRESS_a33663da]]，账号 [[USERNAME_a61905cc]]，身份证 [[ID_CARD_913c82f3]] | 已收到并处理：[[PERSON_b77a8bd8]]、[[ADDRESS_a33663da]]、[[USERNAME_a61905cc]]。其余内容保持不变。 | 已收到并处理：王五、北京市朝阳区建国路1号、wangwu_01。其余内容保持不变。 |
| 各类密钥 | Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U; AWS AKIAIOSFODNN7EXAMPLE; GitHub ghp_1234567890abcdefghijklmnopqrstuvwxyz | Authorization: Bearer [[API_KEY_da5b795c]]; AWS [[API_KEY_015549e1]]; GitHub [[API_KEY_e13f58b9]] | 已收到并处理：[[API_KEY_da5b795c]]、[[API_KEY_015549e1]]、[[API_KEY_e13f58b9]]。其余内容保持不变。 | 已收到并处理：eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U、AKIAIOSFODNN7EXAMPLE、ghp_1234567890abcdefghijklmnopqrstuvwxyz。其余内容保持不变。 |
| 不应误报 | 版本 v1.2.3，日期 2026-12-03，电话 010-12345678，文件 script.py | 版本 v1.2.3，日期 2026-12-03，电话 [[PHONE_2292dd85]]，文件 script.py | 已收到并处理：[[PHONE_2292dd85]]。其余内容保持不变。 | 已收到并处理：010-12345678。其余内容保持不变。 |
| 自定义规则 | 工号 EMP-123456，项目 PRJ-A1B2C3，部署目录 /home/zhangsan/app | 工号 [[EMPLOYEE_ID_13024c0a]]，项目 [[PROJECT_CODE_ee34389a]]，部署目录 /home/[[PATH_USER_180b05ce]]/app | 已收到并处理：[[EMPLOYEE_ID_13024c0a]]、[[PROJECT_CODE_ee34389a]]、[[PATH_USER_180b05ce]]。其余内容保持不变。 | 已收到并处理：EMP-123456、PRJ-A1B2C3、zhangsan。其余内容保持不变。 |
| 姓名/地址/手机 KV | 姓名：赵六，电话：13700137000，地址：上海市浦东新区世纪大道100号 | 姓名：[[PERSON_d90aad96]]，电话：[[PHONE_84786131]]，地址：[[ADDRESS_295005b7]] | 已收到并处理：[[PERSON_d90aad96]]、[[PHONE_84786131]]、[[ADDRESS_295005b7]]。其余内容保持不变。 | 已收到并处理：赵六、13700137000、上海市浦东新区世纪大道100号。其余内容保持不变。 |
| 域名/IPv6/回环 | 访问 https://api.corp.internal/v1，备用 2001:db8::1，本机 127.0.0.1 | 访问 https://[[DOMAIN_bda29c37]]/v1，备用 [[IPV6_ad1bbbaa]]，本机 127.0.0.1 | 已收到并处理：[[DOMAIN_bda29c37]]、[[IPV6_ad1bbbaa]]。其余内容保持不变。 | 已收到并处理：api.corp.internal、2001:db8::1。其余内容保持不变。 |

## 命中统计

| 场景 | 规则候选 | 最终命中 | 命中类型 | 完整还原 |
| --- | --- | --- | --- | --- |
| 普通消息 | 4 | 5 | DOMAIN×1, EMAIL×1, IPV4×1, PERSON×1, PHONE×1 | 是 |
| URL 查询参数 | 3 | 3 | API_KEY×1, PASSWORD×1, USERNAME×1 | 是 |
| .env 配置 | 4 | 4 | API_KEY×1, DOMAIN×1, PASSWORD×1, USERNAME×1 | 是 |
| YAML 配置 | 4 | 4 | DOMAIN×1, IPV4×1, PASSWORD×1, USERNAME×1 | 是 |
| JSON 配置 | 3 | 4 | ID_CARD×1, IPV4×1, PERSON×1, PHONE×1 | 是 |
| 数据库连接串 | 2 | 2 | CREDENTIAL×1, DOMAIN×1 | 是 |
| 不规则散文 | 2 | 4 | ADDRESS×1, ID_CARD×1, PERSON×1, USERNAME×1 | 是 |
| 各类密钥 | 3 | 3 | API_KEY×3 | 是 |
| 不应误报 | 1 | 1 | PHONE×1 | 是 |
| 自定义规则 | 3 | 3 | EMPLOYEE_ID×1, PATH_USER×1, PROJECT_CODE×1 | 是 |
| 姓名/地址/手机 KV | 3 | 3 | ADDRESS×1, PERSON×1, PHONE×1 | 是 |
| 域名/IPv6/回环 | 2 | 2 | DOMAIN×1, IPV6×1 | 是 |
