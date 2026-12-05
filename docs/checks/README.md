# 证据日志说明

这里的每个文件都是 `scripts/run_checks.ps1` 在本机真实跑出来的原始输出，没有手工编辑。
每段以 `PS> python ...` 开头，紧跟该命令的实际 stdout/stderr，最后一行是该命令的 `EXITCODE=`。

| 文件 | 产生命令 | 断言 |
| --- | --- | --- |
| `pytest-sqlite.log` | `powershell -NoProfile -File scripts/run_checks.ps1 -Sqlite` | 100 passed, 1 skipped，EXITCODE=0（默认 SQLite 内存库，离线可跑；1 例 PG 专用线程并发用例 skip） |
| `pytest-sqlite-upsert.log` | 同上，追加 `python -m pytest tests/test_upsert_dialect.py tests/test_concurrency.py` | 9 passed, 1 skipped，EXITCODE=0（upsert 冲突目标 + 唯一索引 + SQLite 交错双会话，全部真跑，不 skip） |
| `pytest-pg16.log` | `powershell -NoProfile -File scripts/run_checks.ps1 -Pg`（`AUDIT_TEST_DATABASE_URL` 指向 PostgreSQL 16） | 100 passed, 1 skipped，EXITCODE=0（含 PG 专用线程并发用例） |
| `alembic-pg16.log` | 同上，`alembic upgrade/downgrade/upgrade/current/check` 五连 | 五个 EXITCODE=0，`alembic check` 报 No new upgrade operations detected |
| `cli-load-pg16.log` | 同上，`audit_catalog.cli check` + 两次 `load` | 首次 created=26，二次 updated=26（幂等），EXITCODE=0 |
| `ac-runtime.log` | `python scripts/demo_ac.py` | AC1 26 条、AC2 两条 WARNING + 未登记告警、AC3 拒绝且未落库、日志脱敏无泄露、upsert 冲突目标渲染 |
| `ac-states.log` | 人工整理自上述日志与用例名 | 逐 AC 状态项 → 期望值 → 实测值 → 证据文件 |

重跑方式见仓库根 `README.md` 的「依赖与运行」一节；PostgreSQL 的连接串只从环境变量读取，
本仓库不含任何口令。
