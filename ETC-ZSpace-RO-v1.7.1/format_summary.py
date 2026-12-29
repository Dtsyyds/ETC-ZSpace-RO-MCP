"""Pure local aggregation over trusted, pre-authorized catalog rows.
The caller supplies exactly one snapshot. No paths, file bodies, DB or network opened.
"""

from pathlib import PurePosixPath

GROUPS = {
    "document": "doc docx odt pdf ppt pptx rtf xls xlsx xlsm ods odp",
    "structured_text": "csv tsv json jsonl yaml yml xml toml ini cfg urdf xacro",
    "plain_text": "txt md rst log html htm tex",
    "code": "py cpp cc c h hpp cxx hxx cmake sh js ts m launch java rs cs go mod",
    "archive": "zip tar tar.gz tar.bz2 tar.xz gz bz2 tgz 7z rar xz",
    "image": "png jpg jpeg tif tiff bmp webp gif svg",
    "video_audio": "mp4 mov avi mkv m4v wav mp3 webm",
    "geometry": "stl glb gltf ply pcd step stp obj dae dwg dxf sldprt sldasm",
    "recording": "mcap db3 bag",
    "opaque_binary": "bin dat raw",
    "program_or_library": "exe dll so pyc a lib sys o deb",
}
TYPES = {ext: group for group, values in GROUPS.items() for ext in values.split()}
SPECIAL = {"cmakelists.txt": "code", "makefile": "code", "dockerfile": "code", "readme": "plain_text"}


def classify(name):
    s = PurePosixPath(name).name.casefold()
    if s in SPECIAL:
        return SPECIAL[s], s
    if ".so." in s and all(v.isdecimal() for v in s.rsplit(".so.", 1)[1].split(".")):
        return "program_or_library", "so_versioned"
    for suffix in ("tar.gz", "tar.bz2", "tar.xz"):
        if s.endswith("." + suffix):
            return "archive", suffix
    ext = PurePosixPath(s).suffix[1:]
    if ext in TYPES:
        return TYPES[ext], ext
    return "other", "unrecognized" if ext else "no_suffix"


def aggregate(rows):
    """Rows are (relative_path, kind, byte_count). Output size bounded by known formats."""
    total = {"files": 0, "bytes": 0}
    groups, formats = {}, {}
    for rel, kind, size in rows:
        if kind == "dir":
            continue
        if (
            kind != "file"
            or type(size) is not int
            or size < 0
            or not isinstance(rel, str)
            or not rel
            or rel.startswith("/")
            or any(v in ("", ".", "..") for v in rel.split("/"))
        ):
            raise ValueError("invalid_catalog_row")
        group, ext = classify(rel)
        for dest in (
            total,
            groups.setdefault(group, {"files": 0, "bytes": 0}),
            formats.setdefault(ext, {"files": 0, "bytes": 0}),
        ):
            dest["files"] += 1
            dest["bytes"] += size
    return {"total": total, "by_group": groups, "by_format": formats, "basis": "filename_only"}
