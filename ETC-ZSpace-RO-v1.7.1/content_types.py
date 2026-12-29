"""Shared schema / version policy. Increment the version whenever decoding changes."""

import team_catalog as tc
from format_summary import classify

VERSION = "v1.3-4"
VIDEO = {"mp4", "mov", "m4v", "avi", "mkv", "webm"}
IMAGE = {"jpg", "jpeg", "png", "webp", "bmp", "gif", "tif", "tiff"}


def kind(row):
    group, ext = classify(row["path"])
    if group in ("plain_text", "structured_text", "code"):
        return "text"
    if ext in IMAGE:
        return "image"
    if ext in VIDEO | {"docx", "pptx", "xlsx", "pdf", "gz", "zip"}:
        return ext
    return None


def spec(row):
    return dict(
        format=kind(row),
        ext=classify(row["path"])[1],
        identity=tc.key(row["id"] + ":" + row["revision"]),
    )


def file_row(con, args):
    row = con.execute("SELECT * FROM items WHERE id=? AND kind='file'", (args["file_id"],)).fetchone()
    if not row:
        raise tc.Problem("unknown_file")
    if row["revision"] != args["expected_revision"]:
        raise tc.Problem("version_changed")
    if not row["stable"]:
        raise tc.Problem("still_settling")
    return row


def store():
    return tc.DB.with_name("content.sqlite3")
