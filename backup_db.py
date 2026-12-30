"""One-time, in-volume SQLite backup before the optimization starts.

The original DB is opened read-only. SQLite's online backup API includes WAL
changes and yields a consistent snapshot, even if the old deployment is live.
The snapshot never leaves the service's volume and is not overwritten.
"""
from contextlib import closing
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile

BACKUP_SUFFIX = ".pre-ram-2026-12-27.sqlite3"


def _check(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RuntimeError("SQLite backup failed integrity check")


def ensure_pre_optimization_backup(db_path):
    if db_path == ":memory:":
        return None
    source = Path(db_path).expanduser()
    if not source.is_file():
        return None  # First install, no existing user data to copy.
    target = source.with_name(source.name + BACKUP_SUFFIX)
    if target.exists():
        _check(target)
        return target

    fd, name = tempfile.mkstemp(prefix=".pre-ram-", suffix=".sqlite3", dir=source.parent)
    os.close(fd)  # mkstemp creates a private (0600) file.
    temp = Path(name)
    try:
        with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=30)) as original:
            pages = original.execute("PRAGMA page_count").fetchone()[0]
            page_size = original.execute("PRAGMA page_size").fetchone()[0]
            if shutil.disk_usage(source.parent).free < pages * page_size + 2 * 1024 * 1024:
                raise RuntimeError("Not enough volume space for a verified SQLite backup")
            with closing(sqlite3.connect(temp, timeout=30)) as copy:
                original.backup(copy, pages=256, sleep=.05)
        _check(temp)
        try:
            os.link(temp, target)  # Never replace an existing verified snapshot.
        except FileExistsError:
            _check(target)
        print("Verified pre-optimization SQLite snapshot created on data volume", flush=True)
        return target
    finally:
        temp.unlink(missing_ok=True)
