"""Local evidence, one row per top-level directory. No file bodies or credentials."""

import importlib.util
import json
import os
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
spec = importlib.util.spec_from_file_location("catalog", Path(__file__).with_name("team_catalog.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


def audit(db=c.DB, source=c.public_root):
    with source() as root, closing(c.reader(db)) as con:
        m = c.meta(con)
        if c.mount_id(root) != m["mount_id"]:
            raise c.Problem("remounted_rescan_required")
        with c.opened(root) as directory, os.scandir(directory) as entries:
            actual = {e.name for e in entries if stat.S_ISDIR(e.stat(follow_symlinks=False).st_mode)}
        rows = [
            dict(r)
            for r in con.execute("""
          WITH paths AS (
              SELECT CASE WHEN instr(n.path,'/')>0 THEN substr(n.path,1,instr(n.path,'/')-1)
                     WHEN n.kind='dir' THEN n.path ELSE '' END top_dir,
                     n.kind,n.bytes,n.stable,n.marker,d.id AS candidate
              FROM items n LEFT JOIN datasets d ON d.id=n.id WHERE n.parent IS NOT NULL
          )
          SELECT top_dir AS directory, SUM(kind='dir') AS dirs_including_top, SUM(kind='file') AS files,
                 SUM(bytes) AS bytes, SUM(stable=0) AS pending_files, COUNT(candidate) AS candidates,
                 SUM(CASE WHEN marker='mcap' THEN 1 ELSE 0 END) AS mcap_files
          FROM paths GROUP BY top_dir ORDER BY top_dir
        """)
        ]
        cataloged = {row["directory"] for row in rows if row["directory"]}
        return dict(
            checked_utc=c.utc(),
            snapshot=m,
            live_top_dirs=len(actual),
            top_dirs_only_in_live=sorted(actual - cataloged),
            top_dirs_only_in_catalog=sorted(cataloged - actual),
            top_match=cataloged == actual,
            by_directory=rows,
            note="Empty directory label denotes root-level files. Only top-level names are live checked.",
        )


if __name__ == "__main__":
    try:
        result = audit()
    except (OSError, c.Problem, sqlite3.Error) as exc:
        print(json.dumps({"error": c.error_code(exc)}))
        raise SystemExit(1) from exc
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["top_match"] and result["snapshot"]["state"] == "ok" else 2)
