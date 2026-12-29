"""Server-controlled instance grants. No identity or authority from MCP input."""

import os, re, stat, json, hashlib
from pathlib import Path
import team_catalog as tc

P = Path(__file__).resolve().parent / "state" / "grants.json"


def require(ok):
    if not ok:
        raise tc.Problem("permission_denied")


def grant(name, scope=None):
    try:
        with os.fdopen(
            os.open(P, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as f:
            st = os.fstat(f.fileno())
            require(
                stat.S_ISREG(st.st_mode)
                and st.st_uid == os.getuid()
                and not st.st_mode & 0o077
                and st.st_nlink == 1
                and st.st_size < 16384
            )
            g = json.load(f)[name]
            require(
                re.fullmatch("[a-z0-9_-]{1,32}", name)
                and type(g["epoch"]) == int
                and g["epoch"] >= 1
                and g["enabled"] is True
                and isinstance(g["scopes"], list)
            )
            require(scope is None or scope in g["scopes"])
            return hashlib.sha256(
                json.dumps([name, g], sort_keys=True).encode()
            ).hexdigest()
    except (OSError, ValueError, KeyError, TypeError):
        raise tc.Problem("permission_denied") from None


def scope(tool):
    if tool in (
        "search_content",
        "archive_list",
        "read_content",
        "read_file_range",
        "media_preview",
        "file_info",
    ):
        return "content"
    if tool.startswith("sensor_") or tool in (
        "aligned_samples",
        "eddy_window",
        "mcap_probe",
    ):
        return "sensor"
    if tool.startswith(("geometry_", "bev_", "result_")) or tool in (
        "asset_metadata",
        "research_catalog",
        "trace_origin",
    ):
        return "derived"
    return "catalog"


def ro():
    return grant("reader")
