# 证据日志说明

这里的每个文件都是 `scripts/run_checks.ps1`（或 `scripts/run_pythonpath_check.ps1`）在本机真实跑出来的原始输出，没有手工编辑。
每段以 `PS> python ...` 开头，紧跟该命令的实际 stdout/stderr，最后一行是该命令的 `EXITCODE=`。

本套用例共 **113 个**。SQLite 与 PostgreSQL 16.16 各跑一轮全量（`112 passed, 1 skipped`），两轮跳过的**不是同一个用例**：
SQLite 跳过的是 PG 专用的线程并发用例（`tests/test_concurrency.py` 里的 `test_concurrent_loads_on_postgres_commit_without_collision`），
PG 跳过的是 SQLite 专用的会话交错用例（`test_interleaved_sessions_on_sqlite_keep_one_row`）。因此每个平台各覆盖 112 例，合计 113 例。

| 文件 | 产生命令 | 断言 |
| --- | --- | --- |
| `pytest-sqlite.log` | `powershell -NoProfile -File scripts/run_checks.ps1 -Sqlite` | 112 passed, 1 skipped，EXITCODE=0（默认 SQLite 内存库，离线可跑；skip 的是 PG 专用线程并发用例） |
| `pytest-sqlite-upsert.log` | 同上，追加 `python -m pytest tests/test_upsert_dialect.py tests/test_concurrency.py` | 9 passed, 1 skipped，EXITCODE=0（upsert 冲突目标 + 唯一索引 + SQLite 交错双会话，全部真跑，不 skip） |
| `pytest-privacy-at-rest.log` | 同上，追加 `python -m pytest tests/test_privacy_at_rest.py` | 7 passed，EXITCODE=0（静态加密：裸 SQL 密文 / ORM 明文 / AAD 绑定 / 无密钥降级） |
| `pytest-catalog-sync.log` | 同上，追加 `python -m pytest tests/test_catalog_sync_safety.py tests/test_catalog_yaml.py` | 40 passed，EXITCODE=0（默认不软删 / 显式开关才删并先告警 / 单事务整体回滚 / YAML 逐条字段） |
| `pytest-pythonpath.log` | `powershell -NoProfile -File scripts/run_pythonpath_check.ps1` | 112 passed, 1 skipped，EXITCODE=0（干净临时 venv，只 `pip install` 运行期依赖，`PYTHONPATH=.` 直接跑，不做 `pip install -e .`） |
| `pytest-pg16.log` | `powershell -NoProfile -File scripts/run_checks.ps1 -Pg`（`AUDIT_TEST_DATABASE_URL` 指向 PostgreSQL 16） | 112 passed, 1 skipped，EXITCODE=0（skip 的是 SQLite 专用会话交错用例） |
| `alembic-pg16.log` | 同上，`alembic upgrade/downgrade/upgrade/current/check` 五连 | 五个 EXITCODE=0，`alembic check` 报 No new upgrade operations detected |
| `cli-load-pg16.log` | 同上，`audit_catalog.cli check` + 两次 `load` | 首次 created=26，二次 updated=26（幂等），EXITCODE=0 |
| `ac-runtime.log` | `python scripts/demo_ac.py` | AC1 26 条、AC2 两条 WARNING + 未登记告警、AC3 拒绝且未落库、日志脱敏无泄露、upsert 冲突目标渲染、静态加密裸查为 enc:v1: 且读回原值、软删默认 0 且显式开关才删 |
| `ac-states.log` | 人工整理自上述日志与用例名 | 逐 AC 状态项 → 期望值 → 实测值 → 证据文件 |

重跑方式见仓库根 `README.md` 的「依赖与运行」一节；PostgreSQL 的连接串与 `AUDIT_FIELD_KEY` 只从环境变量读取，
本仓库不含任何口令。
