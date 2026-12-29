"""Dynamic research artifact discovery and validated dispatch. No caller paths."""

from collections import Counter
import content_query, content_types as ct, team_catalog as tc, source_ro as src
import sandbox

GROUPS = {
    "geometry": ("stl", "ply", "glb", "pcd", "obj", "xyz"),
    "cad_metadata": (
        "dae",
        "step",
        "stp",
        "iges",
        "igs",
        "urdf",
        "xacro",
        "osgt",
        "sdf",
        "gltf",
    ),
    "trajectory": ("tum", "traj", "trajectory"),
    "calibration": ("calib", "intrinsics", "extrinsics"),
    "map": ("pgm", "bt", "ot", "osm"),
    "manifest": ("origin.json",),
    "array": ("npy", "npz"),
    "bev": ("bev.zip",),
    "experiment": ("mcap", "bag"),
    "report": ("pdf", "docx", "pptx", "md", "rst", "html", "txt"),
    "table": ("csv", "xlsx", "json", "jsonl", "yaml", "yml", "tsv"),
    "media": tuple(ct.IMAGE | ct.VIDEO),
}


def classify(name):
    name = name.casefold()
    if name.endswith(".origin.json"):
        return "manifest", "origin.json"
    if name.endswith((".json", ".yaml", ".yml", ".txt", ".csv")):
        for group, tokens in {
            "calibration": ["calib", "intrinsic", "extrinsic", "标定"],
            "trajectory": ["trajectory", "轨迹"],
            "manifest": ["manifest", "清单"],
            "map": ["map.", "地图"],
        }.items():
            if any(k in name for k in tokens):
                return group, name.rpartition(".")[2]
    fmt = (
        "bev.zip"
        if name.endswith(".bev.zip")
        else name.rpartition(".")[2]
        if "." in name
        else ""
    )
    return next((k for k, v in GROUPS.items() if fmt in v), "other"), fmt


def integer(a, b):
    return dict(type="integer", minimum=a, maximum=b)


def string(n, pattern=None):
    s = dict(type="string", minLength=1, maxLength=n)
    if pattern:
        s["pattern"] = pattern
    return s


def choice(*keys):
    return dict(type="string", enum=list(keys))


ID = string(64, "[0-9a-f]{64}")
FILE = {
    "file_id": ID,
    "expected_revision": string(128, "[0-9]+:[0-9]+:-?[0-9]+:-?[0-9]+"),
}
PAGE = dict(offset=integer(0, 2**31 - 1), limit=integer(1, 100))
AXES = choice("xy", "xz", "yz")
DEC = r"-?[0-9]{1,14}(?:[.][0-9]{1,12})?"
FILTER = dict(bounds=string(180, ",".join([DEC] * 6)), voxel=string(28, DEC))
SPECS = {
    "trace_origin": (
        "按 file_id+expected_revision、dataset_id 或 sample_id 选一项，双向追溯显式清单。来源时间范围不证明像素对应。",
        {},
        dict(
            **FILE,
            dataset_id=ID,
            sample_id=string(160, "[A-Za-z0-9_-]+"),
            asset_id=ID,
            offset=integer(0, 2**31 - 1),
            limit=integer(1, 5),
        ),
    ),
    "asset_metadata": (
        "有界核验 CAD、XML 或 glTF 结构。未知格式只返回来源元数据。",
        FILE,
        {},
    ),
    "research_catalog": (
        "按项目、成果类型或名称筛选全目录。分类仅按后缀，后续工具核验内容。翻页请携带 snapshot。",
        {},
        dict(
            project=string(255),
            family=choice(*GROUPS, "other"),
            query=string(160),
            snapshot=string(64),
            **PAGE,
        ),
    ),
    "geometry_info": (
        "三维模型或点云的局部坐标边界、原始点数与编码。无单位推断。",
        FILE,
        {},
    ),
    "geometry_sample": (
        "按文件原始顶点索引和步长读取坐标，不作配准。",
        FILE,
        dict(**PAGE, **FILTER, stride=integer(1, 100000)),
    ),
    "geometry_preview": (
        "有界正交投影预览。标明抽样数及坐标轴。",
        FILE,
        dict(axes=AXES, **FILTER),
    ),
    "bev_overview": ("读取场景 BEV 清单和图层元数据，不取外部链接。", FILE, {}),
    "bev_window": (
        "按原始数组列 x 和行 y 读取 hits 与 zmax_m，空值为 null。",
        dict(**FILE, asset_id=ID, x=integer(0, 999999), y=integer(0, 999999)),
        dict(width=integer(1, 24), height=integer(1, 24)),
    ),
    "bev_preview": (
        "读取清单内固定预览层，返回缩略图。",
        dict(**FILE, asset_id=ID),
        dict(layer=choice("coverage", "height", "rgb")),
    ),
}
NAMES = tuple(SPECS)


def definitions(tool):
    for n, (desc, req, opt) in SPECS.items():
        t = tool(n, desc, dict(**req, **opt))
        t["inputSchema"]["required"] = list(req)
        yield t


def browse(args):
    with src.root() as (root, db):
        snap = tc.meta(db)["snapshot"]
        if args.get("snapshot", snap) != snap:
            raise tc.Problem("snapshot_changed")
        start = args.get("offset", 0)
        limit = args.get("limit", 25)
        counts = Counter()
        sizes = Counter()
        items = []
        count = 0
        byte_total = 0
        for r in db.execute(
            "SELECT id,revision,path,name,bytes,stable FROM items WHERE kind='file' ORDER BY path"
        ):
            project = r["path"].partition("/")[0]
            if (
                args.get("project", project) != project
                or args.get("query", "").casefold() not in r["path"].casefold()
            ):
                continue
            category, ext = classify(r["name"])
            if args.get("family", category) != category:
                continue
            counts[category] += 1
            sizes[category] += r["bytes"]
            byte_total += r["bytes"]
            if (
                start <= count < start + limit
                and sum(len(x["path"].encode()) + 400 for x in items)
                + len(r["path"].encode())
                < 70000
            ):
                items.append(
                    dict(
                        file_id=r["id"],
                        expected_revision=r["revision"],
                        path=r["path"],
                        stable=bool(r["stable"]),
                        bytes=r["bytes"],
                        family=category,
                        format=ext,
                    )
                )
            count += 1
        end = start + len(items)
        return dict(
            snapshot=snap,
            total=count,
            bytes=byte_total,
            families=counts,
            bytes_by_family=sizes,
            items=items,
            next_offset=end if end < count else None,
        )


def dispatch(method, args):
    if method not in SPECS or method == "research_catalog":
        raise tc.Problem("invalid_method")
    with src.root() as base:
        r = ct.file_row(base[1], args)
        family, ext = classify(r["name"])
        if method != "asset_metadata" and family != method.split("_")[0]:
            raise tc.Problem("format_mismatch")
        opts = {k: v for k, v in args.items() if k not in FILE}
        with src.opened_marker(base, r) as (fd, _):
            data = sandbox.decode(
                fd, dict(format="spatial", ext=ext, action=method, **opts)
            )["data"]
        return dict(file_id=r["id"], revision=r["revision"], format=ext, **data)


def query(name, args):
    if name == "trace_origin":
        import origins

        return origins.trace(args)
    if name == "research_catalog":
        return browse(args)
    return content_query.broker(name, args)
