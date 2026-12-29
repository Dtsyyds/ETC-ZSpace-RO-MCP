"""Resolve snapshot markers. Dataset identity depends exclusively on share and path."""

import os
import re
from dataclasses import dataclass

import team_catalog as tc
from source_ro import Refused


@dataclass
class Dataset:
    id: str
    path: str
    name: str
    markers: list
    run: dict | None
    manifest: dict | None
    parts: dict
    issues: list

    @property
    def header(self):
        return self.run or self.manifest

    def require_ready(self):
        if self.issues:
            raise Refused(self.issues[0])


def resolve(base, token):
    root, con = base
    info = tc.resolve_dataset(con, root, token)
    rows = [
        dict(x) for x in con.execute("SELECT * FROM items WHERE dataset=? ORDER BY path", (info["id"],))
    ]
    runs = [r for r in rows if r["marker"] == "run"]
    manifests = [r for r in rows if r["marker"] == "metadata"]
    parts = {}
    issues = []
    if len(runs) > 1 or len(manifests) > 1:
        issues.append("ambiguous_metadata")
    if any(not r["stable"] for r in rows):
        issues.append("still_settling")
    if not runs and not manifests:
        issues.append("unsupported_orphan_mcap")
    prefixes = set()
    for r in rows:
        if r["marker"] != "mcap":
            continue
        m = re.fullmatch(r"(.+)_([0-9]{1,15})\.mcap", r["name"], re.I)
        if not m:
            issues.append("unsupported_part_name")
            continue
        num = int(m[2])
        prefixes.add((r["parent"], m[1]))
        if num in parts:
            issues.append("duplicate_part")
            parts[num] = None
        else:
            parts[num] = r
    if len(prefixes) > 1:
        issues.append("part_identity_mismatch")
    if not parts or sorted(parts) != list(range(len(parts))):
        issues.append("missing_part")
    if (
        not manifests
        and con.execute("SELECT 1 FROM sqlite_master WHERE name='history' AND type='table'").fetchone()
    ):
        previous = con.execute("SELECT expected FROM history WHERE id=?", (info["id"],)).fetchone()
        if previous and previous[0] > len(parts) and "missing_part" not in issues:
            issues.append("missing_part")
    if len(parts) > 256:
        issues.append("locator_capacity_exceeded")
    return Dataset(
        info["id"],
        info["path"],
        info["name"],
        rows,
        runs[0] if len(runs) == 1 else None,
        manifests[0] if len(manifests) == 1 else None,
        dict(sorted(parts.items())),
        issues,
    )


def verify_parts(base, b):
    b.require_ready()
    root, con = base
    # Include a newly created bag/ even if the last snapshot did not know about it.
    expected = {x["path"] for x in b.markers}
    found = set()

    def inspect(folder, nested=False):
        with tc.opened(root, folder) as fd, os.scandir(fd) as stream:
            names = {x.name for x in stream}
        if nested and any(tc.marker(n) == "run" for n in names):
            return
        for name in names:
            path = folder + "/" + name if folder else name
            if tc.marker(name):
                found.add(path)
            if not nested and b.run and name.casefold() == "bag":
                inspect(path, True)

    inspect(b.path)
    if found != expected:
        raise Refused("inventory_changed")
    for x in b.markers:
        tc.check_row(root, x)
