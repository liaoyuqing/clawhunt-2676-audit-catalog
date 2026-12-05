# audit-catalog · 敏感操作目录（S2-AUDIT-005）

把「哪些操作算敏感」从代码里搬进配置：`audit_catalog/catalog.yaml` 是唯一事实源，加载后写入
`audit_catalog` 表；所有审计写入都先过 `GuardedWriteService`，未登记的操作放行但记警告日志，
要求操作原因的操作为空则拒绝写入。

## 目录结构

```text
audit_catalog/
  catalog.yaml            # 26 项目录配置（唯一事实源）
  catalog.py              # YAML 解析 + 校验 + 表模型 + upsert 同步
  gate.py                 # 写入守卫：登记判定、原因校验、实时告警
  api.py                  # FastAPI：目录查询 + 受控写入
  cli.py                  # python -m audit_catalog.cli check|load
  db.py                   # 引擎/会话工厂（只读环境变量）
alembic/versions/         # 0001_create_audit_catalog
tests/                    # 87 个用例（含 property-based、并发、日志脱敏）
docs/checks/              # 真实运行日志（pytest / alembic / CLI / AC 演示）
scripts/demo_ac.py        # 逐 AC 的证据脚本，输出 docs/checks/ac-runtime.log
```

## 依赖与运行

Python 3.11+；`SQLAlchemy 2`、`pydantic 2`、`PyYAML`、`alembic`、`fastapi`（测试另需 `pytest`、`httpx`）。

```powershell
python -m pip install -e ".[test]"
python -m pytest -q                     # 默认 SQLite 内存库，离线可跑
python -m audit_catalog.cli check       # 只校验 YAML 字段与条目数
python -m uvicorn audit_catalog.api:app --port 8801
```

`check` 的预期输出：

```text
OK .../audit_catalog/catalog.yaml
entries=26 modules=10 levels=普通:4/敏感:11/高危:11 requires_reason=21 realtime_alert=11
```

### 连接 PostgreSQL 16

连接串**只从环境变量读**，不进代码、不进 YAML：

```powershell
$env:AUDIT_DATABASE_URL = "postgresql+psycopg://<用户>:<口令>@<主机>:<端口>/<库名>"
python -m alembic upgrade head
python -m audit_catalog.cli load --org <uuid> --site <uuid> --actor <uuid>
```

迁移会建出 `audit_catalog`（唯一索引 `org_id + action`）与 `audit_events` 两张表，
两表都带 `id/org_id/site_id/created_at/created_by/updated_at/deleted_at`。

测试跑在 PG 上时只需设 `AUDIT_TEST_DATABASE_URL`（同样只走环境变量），夹具会自动建表并在结束后清理：

```powershell
$env:AUDIT_TEST_DATABASE_URL = "postgresql+psycopg://<用户>:<口令>@<主机>:<端口>/<库名>"
python -m pytest -q
```

## 目录字段

| 字段 | 含义 | 取值 |
| --- | --- | --- |
| `action` | 机器码，调用方上报的字符串 | 点分小写，如 `member.phone.view_plain` |
| `display_name` | 中文名称 | 非空 |
| `module` | 所属模块 | 如 会员档案 / 权限中心 / 审计日志 |
| `sensitivity` | 敏感级 | 普通 / 敏感 / 高危（落库为 `normal/sensitive/high_risk`） |
| `requires_reason` | 是否必须填操作原因 | bool |
| `realtime_alert` | 是否触发实时告警 | bool |

加载器对重复 `action`、未知敏感级、非布尔标志、缺字段一律抛 `CatalogFormatError`，不做静默兜底；
`sync_catalog_table` 以 `(org_id, action)` 为键 upsert，配置里被删掉的行软删除（`deleted_at` 置值）而不是物理删除。

同步用单语句 `INSERT ... ON CONFLICT (org_id, action) DO UPDATE`（PostgreSQL 与 SQLite 双支持），
不做「先查后写」，因此两个会话同时 load 也不会撞唯一索引：冲突由数据库自己消解，最终每 action 恰好一行。
并发行为由 `tests/test_concurrency.py` 覆盖：连续整目录 load 断言无 `IntegrityError`、每 action 恰一行、重载 `created=0`；PostgreSQL 上另有两线程 `Barrier` 真并发用例。

## 写入守卫

`GuardedWriteService.record(request)` 的顺序是：查目录 → 未登记则 `logger.warning` 并标记
`registered=False`（事件照常落库，`warnings=("unregistered_action",)`）→ 若该操作要求原因而原因为空
（含全空白、全角空格、换行制表）对应该操作为「缺失」，抛 `ReasonRequiredError`，**不写任何事件**；
原因不做长度下限，只要去空白后非空即通过（单字原因同样接受）→ 需要告警的操作写事件后
触发 `AlertSink`（HTTP 层返回 201 + `alert_fired=true`）。

```python
service = GuardedWriteService(session, org_id=org_id, alert_sink=sink)
decision = service.record(AuditWriteRequest(
    action="member.org.delete", actor_id=actor, target_type="member_org",
    target_id="org-demo-0001", reason="会员企业退租，合同已终止", site_id=site_id,
))
```

## 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 存活探针 |
| GET | `/api/v1/audit/catalog` | 列当前组织生效目录（org 取自 `X-Org-Id` 头） |
| POST | `/api/v1/audit/events` | 受控写入；缺原因 422，未登记 201 + `warnings`，缺身份头 401 `identity_required`，密钥不符 401 `gateway_secret_required` |

两个业务接口都要求 `X-Gateway-Secret` 头与服务端环境变量 `AUDIT_GATEWAY_SECRET` 一致（常量时间比较）。
**未配置该环境变量时一律拒绝（fail-closed）**，不会退化成「不校验就放行」。

拒绝不依赖调用方记得回滚：`GuardedWriteService.record` 在抛 `AuditRejected`/子类之前先 `session.rollback()`，
且事件对象在 `session.add` 之前就已判定失败（根本不会构造）；接口层 `except` 分支再 rollback 一次才回 422/409，
返回体固定 `{"detail": {"code": ..., "action": ...}}`。被拒的请求既不留下半行数据，也不污染连接，同一 session 可继续使用。

## 日志脱敏

日志里只允许出现 **action 名、org id、event id**。操作原因（`reason`）与 `target_id` 属自由文本/潜在 PII，
一律不进日志：

- `reason_for_log()` 只输出 `len` 与最多前 2 个字符（`REASON_LOG_PREFIX = 2`），其余替换成 `<redacted>`；
- `safe_repr()` 默认连前缀都不给，只给长度；
- 空白原因先被 `normalize_reason()` 归一成 `None`，日志里显示 `reason=None`。

`tests/test_log_redaction.py` 用 `caplog` 抓全部 WARNING/INFO，断言手机号、邮箱、身份证样串与整段原因原文都不出现，
同时断言脱敏没有把 action 名一起抹掉。

## 对接点（接口桩）

本单不依赖其他工单，以下位置按约定留桩，集成时替换实现即可：

- **实时告警**：`audit_catalog/gate.py` 的 `AlertSink` 协议与 `InMemoryAlertSink`。真实通道
  （Redis 发布 / 消息队列 / 告警中心 webhook）由宿主注入，`GuardedWriteService(alert_sink=...)` 即完成对接，
  业务代码无需改动。
- **身份与组织（已实现，不再从请求体收）**：服务本身不做登录，身份一律来自上游鉴权网关注入的三个可信请求头
  `X-Org-Id` / `X-Site-Id` / `X-Actor-Id`，由 `audit_catalog/api.py` 的 `current_identity` 依赖解析；
  任一缺失或不是合法 UUID 直接 401 `identity_required`，请求不会进入写路径。请求体 `AuditWriteIn` 只描述
  「发生了什么」（action / target_type / target_id / reason），即使塞进 `org_id` 也会被忽略。
  身份头之外还有第二道闸门 `X-Gateway-Secret`（见上），**没有共享密钥就伪造不了身份**；剥离同名头退化为
  次要边界问题，不再是跨租户隔离的唯一依赖。本服务不校验用户令牌本身。
- **审计投递下游**：事件写入 `audit_events` 表，若后续有独立的审计查询服务，按 `audit_events` 的列直接对接。

## 证据

`docs/checks/` 下的日志都是本机真实运行输出：`pytest-sqlite.log`、`pytest-pg16.log`（PostgreSQL 16.16）、
`alembic-pg16.log`（upgrade→downgrade→upgrade→current→check 五步全 0）、`cli-load-pg16.log`（首次 created=26、二次 updated=26）、
`ac-runtime.log`（AC1/AC2/AC3 逐条现场输出）。每个文件的产生命令见 `docs/checks/README.md`。