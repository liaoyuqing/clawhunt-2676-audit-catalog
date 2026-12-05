"""`python -m audit_catalog.cli` — validate the YAML and load it into the table."""

from __future__ import annotations

import argparse
import sys
import uuid
from collections import Counter
from pathlib import Path

from audit_catalog.catalog import Sensitivity, load_catalog_from_yaml, sync_catalog_table

DEFAULT_YAML = Path(__file__).with_name("catalog.yaml")


def _summary(entries) -> str:
    levels = Counter(e.level_label for e in entries)
    reasons = sum(1 for e in entries if e.requires_reason)
    alerts = sum(1 for e in entries if e.realtime_alert)
    modules = len({e.module for e in entries})
    return (
        f"entries={len(entries)} modules={modules} "
        f"levels=普通:{levels.get('普通', 0)}/敏感:{levels.get('敏感', 0)}/高危:{levels.get('高危', 0)} "
        f"requires_reason={reasons} realtime_alert={alerts}"
    )


def _shown(path: Path) -> str:
    """Print the path relative to the working directory when possible (logs stay portable)."""
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.name


def cmd_check(args: argparse.Namespace) -> int:
    entries = load_catalog_from_yaml(args.yaml)
    print(f"OK {_shown(Path(args.yaml))}")
    print(_summary(entries))
    if len(entries) < args.min_entries:
        print(f"FAIL expected at least {args.min_entries} entries, got {len(entries)}")
        return 1
    return 0


def cmd_load(args: argparse.Namespace) -> int:
    from audit_catalog.catalog import Base
    from audit_catalog.db import build_engine, session_factory
    from audit_catalog.gate import AuditEvent

    entries = load_catalog_from_yaml(args.yaml)
    engine = build_engine(args.database_url)
    Base.metadata.create_all(engine, tables=[t for t in Base.metadata.sorted_tables])
    maker = session_factory(engine)
    with maker() as session:
        result = sync_catalog_table(
            session,
            entries,
            org_id=uuid.UUID(args.org),
            site_id=uuid.UUID(args.site),
            actor_id=uuid.UUID(args.actor),
            deactivate_missing=args.deactivate_missing,
        )
        session.commit()
    print(
        f"loaded {result.total} entries: created={result.created} updated={result.updated} "
        f"deactivated={len(result.deactivated)}" + (f" {list(result.deactivated)}" if result.deactivated else "")
    )
    print(_summary(entries))
    print(f"levels={Sensitivity.NORMAL.value},{Sensitivity.SENSITIVE.value},{Sensitivity.HIGH_RISK.value}")
    print("AUDIT EVENT TABLE:", AuditEvent.__tablename__)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="audit_catalog.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="validate the YAML only")
    check.add_argument("--yaml", type=Path, default=DEFAULT_YAML)
    check.add_argument("--min-entries", type=int, default=20)
    check.set_defaults(func=cmd_check)

    load = sub.add_parser("load", help="upsert the YAML into audit_catalog")
    load.add_argument("--yaml", type=Path, default=DEFAULT_YAML)
    load.add_argument("--org", required=True)
    load.add_argument("--site", required=True)
    load.add_argument("--actor", required=True)
    load.add_argument("--database-url", default=None)
    load.add_argument(
        "--deactivate-missing",
        action="store_true",
        help="soft-delete catalog rows absent from the YAML (off by default)",
    )
    load.set_defaults(func=cmd_load)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
