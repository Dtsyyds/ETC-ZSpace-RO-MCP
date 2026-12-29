"""Sandbox only. No extraction, external references, pickle or dynamic code."""

import sys, base64, io, json, math, os, re, stat, struct, zipfile, zlib
import numpy as np
from PIL import Image, ImageDraw

M = 1024 * 1024
CAP = 3_000_000


def need(ok, code="invalid_geometry"):
    if not ok:
        raise worker.Refusal(code)


def positive(n):
    need(0 < n <= CAP, "point_limit")
    return n


def line(f):
    b = f.readline(4097)
    need(b and len(b) <= 4096 and f.tell() <= 65536, "header_limit")
    return b.decode("ascii").strip().split()


def table(f, fields, n, encoding):
    positive(n)
    names = [k for k, _ in fields]
    need(3 <= len(names) <= 32 and all(k in names for k in "xyz"))
    cols = [names.index(k) for k in "xyz"]
    if encoding == "ascii":
        a = np.loadtxt(f, dtype="f8", comments=None, usecols=cols, max_rows=n, ndmin=2)
    else:
        need(
            encoding in ("binary", "binary_little_endian", "binary_big_endian"),
            "unsupported_encoding",
        )
        dt = np.dtype(fields).newbyteorder(
            ">" if encoding == "binary_big_endian" else "<"
        )
        need(dt.itemsize * n <= 128 * M, "input_limit")
        arr = np.frombuffer(f.read(dt.itemsize * n), dtype=dt, count=n)
        a = np.column_stack([arr[k] for k in "xyz"]).astype("f8")
    need(a.shape == (n, 3))
    return a, dict(encoding=encoding, fields=names, scope="vertex")


def ply(f):
    need(line(f) == ["ply"])
    _, encoding, version = line(f)
    need(_ == "format" and version == "1.0")
    ty = dict(
        char="i1",
        uchar="u1",
        short="i2",
        ushort="u2",
        int="i4",
        uint="u4",
        float="f4",
        double="f8",
        float32="f4",
        float64="f8",
        uint8="u1",
        int32="i4",
        uint32="u4",
    )
    fields = []
    section = None
    n = None
    while True:
        a = line(f)
        if not a or a[0] in ("comment", "obj_info"):
            continue
        if a[0] == "end_header":
            break
        if a[0] == "element":
            section = a[1]
            if n is None:
                need(section == "vertex")
                n = int(a[2])
            elif section == "vertex":
                need(False)
        elif section == "vertex":
            need(
                a[0] == "property"
                and len(a) == 3
                and a[1] in ty
                and re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]{0,63}", a[2])
            )
            fields.append((a[2], ty[a[1]]))
    return table(f, fields, n, encoding)


def pcd(f):
    h = {}
    while "DATA" not in h:
        a = line(f)
        if a and not a[0].startswith("#"):
            h[a[0]] = a[1:]
    names = h["FIELDS"]
    need(all(i == "1" for i in h.get("COUNT", ["1"])), "pcd_count")
    fields = []
    for name, t, size in zip(names, h["TYPE"], h["SIZE"], strict=True):
        need(t in ("F", "U", "I") and size in ("1", "2", "4", "8"))
        fields.append((name, t.lower() + size))
    n = int(h["POINTS"][0])
    need(int(h["WIDTH"][0]) * int(h["HEIGHT"][0]) == n)
    return table(f, fields, n, h["DATA"][0])


def glb(f, size):
    magic, ver, length, jlen, kind = struct.unpack("<4sIII4s", f.read(20))
    need(
        (magic, ver, length, kind) == (b"glTF", 2, size, b"JSON") and 0 < jlen <= 4 * M
    )
    j = json.loads(f.read(jlen))
    need(
        len(j["buffers"]) == 1
        and "uri" not in j["buffers"][0]
        and all("uri" not in a for a in j.get("images", [])),
        "external_reference",
    )
    blen, kind = struct.unpack("<I4s", f.read(8))
    need(kind == b"BIN\0" and f.tell() + blen == size)
    b = f.read(blen)
    seen = set()
    arr = []
    count = 0

    def at(items, key):
        need(type(key) == int and 0 <= key < len(items))
        return items[key]

    for mesh in j["meshes"]:
        for prim in mesh["primitives"]:
            key = prim["attributes"]["POSITION"]
            if key in seen:
                continue
            seen.add(key)
            ac = at(j["accessors"], key)
            v = at(j["bufferViews"], ac["bufferView"])
            need(
                ac["type"] == "VEC3"
                and ac["componentType"] == 5126
                and "sparse" not in ac
                and v["buffer"] == 0
                and "extensions" not in v,
                "unsupported_accessor",
            )
            n = positive(ac["count"])
            count = positive(count + n)
            stride = v.get("byteStride", 12)
            start = v.get("byteOffset", 0)
            off = ac.get("byteOffset", 0)
            need(
                12 <= stride <= 252
                and stride % 4 == 0
                and start >= 0
                and off >= 0
                and off + (n - 1) * stride + 12 <= v["byteLength"] <= blen - start
            )
            arr.append(np.ndarray((n, 3), "<f4", b, start + off, (stride, 4)))
    return np.vstack(arr), dict(
        encoding="glTF2",
        scope="unique_POSITION_accessors_mesh_local_no_node_transforms",
        meshes=len(j["meshes"]),
        accessors=len(seen),
    )


def vertices(f, ext):
    size = os.fstat(f.fileno()).st_size
    need(0 < size <= 128 * M, "input_limit")
    if ext == "ply":
        return ply(f)
    if ext == "pcd":
        return pcd(f)
    if ext == "glb":
        return glb(f, size)
    if ext == "stl" and size >= 84:
        n = struct.unpack("<I", f.read(84)[80:])[0]
        if size == 84 + 50 * n:
            positive(n * 3)
            return np.ndarray((n, 3, 3), "<f4", f.read(), 12, (50, 12, 4)).reshape(
                (-1, 3)
            ), dict(encoding="binary", triangles=n, scope="triangle_corners")
        f.seek(0)
    if ext == "xyz":
        a = np.loadtxt(f, usecols=(0, 1, 2), max_rows=CAP + 1, ndmin=2)
        positive(len(a))
        return a, dict(encoding="ascii", scope="point")
    need(ext in ("obj", "stl"))
    a = []
    for raw in f:
        need(len(raw) <= 8192 and b"\0" not in raw, "not_ascii_geometry")
        t = raw.split()
        if t and t[0] == (b"v" if ext == "obj" else b"vertex"):
            need(len(t) >= 4)
            a.append([float(x) for x in t[1:4]])
            positive(len(a))
    positive(len(a))
    need(ext != "stl" or len(a) % 3 == 0)
    return np.asarray(a), dict(
        encoding="ascii",
        scope="vertex" if ext == "obj" else "triangle_corners",
        triangles=len(a) // 3 if ext == "stl" else None,
    )


def jpeg(im):
    im = im.convert("RGB")
    im.thumbnail((384, 384))
    for q in [80, 60, 40]:
        b = io.BytesIO()
        im.save(b, "JPEG", quality=q)
        if b.tell() < 60000:
            return dict(
                image=base64.b64encode(b.getvalue()).decode(), preview_size=im.size
            )
    need(False, "preview_limit")


def select_points(pts, s):
    raw = dict(
        raw_points=len(pts),
        raw_minimum=pts.min(0).tolist(),
        raw_maximum=pts.max(0).tolist(),
    )
    if "bounds" in s:
        v = np.array([float(x) for x in s["bounds"].split(",")])
        need(
            v.shape == (6,) and np.isfinite(v).all() and (v[:3] <= v[3:]).all(),
            "invalid_bounds",
        )
        pts = pts[((pts >= v[:3]) & (pts <= v[3:])).all(axis=1)]
        need(len(pts) > 0, "empty_region")
    raw.update(clipped_points=len(pts), bounds_rule="closed_native_xyz")
    if "voxel" in s:
        step = float(s["voxel"])
        need(1e-9 <= step <= 1e12, "invalid_voxel")
        idx = np.floor(pts.astype("f8") / step)
        need(np.abs(idx).max() < 2**52, "voxel_overflow")
        ids = np.unique(
            idx.astype("<i8").view("V24").reshape(-1)
            if idx.flags.c_contiguous
            else np.ascontiguousarray(idx, dtype="<i8").view("V24").reshape(-1),
            return_index=True,
        )[1]
        pts = pts[np.sort(ids)]
        raw.update(voxel=step, voxel_rule="floor_origin_zero_first_in_source_order")
    return pts, raw


def metadata(f, s):
    ext = s["ext"]
    b = f.read(1048577)
    out = dict(
        verified=False,
        scope="metadata_only",
        units=None,
        frame=None,
        reason="unknown_format",
    )
    if ext == "osgt":
        need(b.startswith(b"#Ascii Scene") and b"#Version " in b[:128])
        return dict(out, verified=True, reason="osgt_header_only")
    if len(b) > 1048576 and ext in ("step", "stp", "dae"):
        f.seek(-4096, 2)
        tail = f.read(4096).rstrip()
        if ext == "dae":
            need(
                b"<!DOCTYPE" not in b
                and b"<!ENTITY" not in b
                and b"\x00" not in b
                and tail.endswith(b"</COLLADA>")
            )
            import xml.etree.ElementTree as ET

            parser = ET.XMLPullParser(events=("start",))
            parser.feed(b[:65536])
            names = list(parser.read_events())
            need(names[0][1].tag.rsplit("}", 1)[-1] == "COLLADA")
            unit = next(
                (
                    x.get("meter")
                    for _, x in names
                    if x.tag.rsplit("}", 1)[-1] == "unit"
                ),
                None,
            )
            return dict(
                out,
                verified=True,
                reason="collada_header_and_tail_only",
                metre_per_unit=unit,
            )
        need(
            b.lstrip().startswith(b"ISO-10303-21;")
            and b"HEADER;" in b
            and b"DATA;" in b
            and tail.endswith(b"END-ISO-10303-21;")
        )
        return dict(out, verified=True, reason="step_header_and_tail_only")
    if len(b) > 1048576:
        return dict(out, reason="metadata_limit")
    if ext in ("urdf", "dae", "xacro", "sdf"):
        import xml.etree.ElementTree as ET

        need(
            b"<!" not in re.sub(rb"<!--.*?-->", b"", b, flags=re.S) and b"\0" not in b,
            "xml_declaration_denied",
        )
        root = worker.ET.fromstring(b, forbid_dtd=True)
        name = root.tag.rsplit("}", 1)[-1]
        need(
            name == ("COLLADA" if ext == "dae" else "sdf" if ext == "sdf" else "robot"),
            "wrong_root",
        )
        tags = [e.tag.rsplit("}", 1)[-1] for e in root.iter()]
        if ext == "xacro":
            out.update(xacro_namespace=b"xmlns:xacro" in b, dialect="xacro" if b"xmlns:xacro" in b else "robot_xml_only")
        out.update(
            verified=True,
            root=name,
            links=tags.count("link"),
            joints=tags.count("joint"),
            reason="no_macro_or_external_resolution",
        )
        if ext == "dae":
            unit = root.find(".//{*}asset/{*}unit")
            if unit is not None:
                out.update(metre_per_unit=unit.get("meter"))
    elif ext == "gltf":
        m = json.loads(b)
        need(m["asset"]["version"] == "2.0" and isinstance(m.get("meshes", []), list))
        out.update(
            verified=True,
            mesh_count=len(m.get("meshes", [])),
            external_references=sum(
                "uri" in k for k in m.get("buffers", []) + m.get("images", [])
            ),
            reason="external_buffers_disabled",
        )
    elif ext in ("step", "stp"):
        need(
            b.lstrip().startswith(b"ISO-10303-21;")
            and b"HEADER;" in b
            and b"DATA;" in b
            and b.rstrip().endswith(b"END-ISO-10303-21;")
        )
        out.update(verified=True, reason="step_envelope_only")
    return out


def geometry(f, s):
    pts, meta = vertices(f, s["ext"])
    need(
        len(pts) and np.isfinite(pts).all() and np.abs(pts).max() <= 1e20,
        "invalid_coordinates",
    )
    pts, raw = select_points(pts, s)
    meta.update(
        raw, frame=None, calibration=None, coordinate_space="native_local_no_transform"
    )
    lo = pts.min(0)
    hi = pts.max(0)
    out = dict(
        **meta,
        points=len(pts),
        minimum=lo.tolist(),
        maximum=hi.tolist(),
        units="native_unspecified",
    )
    if s["action"] == "geometry_sample":
        i = s.get("offset", 0)
        step = s.get("stride", 1)
        end = i + step * s.get("limit", 32)
        need(i < len(pts), "out_of_range")
        out.update(
            offset=i,
            stride=step,
            xyz=pts[i:end:step].tolist(),
            next_offset=end if end < len(pts) else None,
        )
    elif s["action"] == "geometry_preview":
        axes = s.get("axes", "xy")
        cols = ["xyz".index(k) for k in axes]
        step = max(1, math.ceil(len(pts) / 40000))
        p = pts[::step, cols].astype("f8")
        p = (
            (p - (hi[cols].astype("f8") + lo[cols]) / 2)
            * 344
            / max(float((hi[cols] - lo[cols]).max()), 1e-25)
        )
        im = Image.new("RGB", (384, 384), (16, 29, 40))
        ImageDraw.Draw(im).point(
            [(192 + int(x), 192 - int(y)) for x, y in p], fill=(88, 211, 216)
        )
        out.update(**jpeg(im), axes=axes, displayed=len(p))
    return out


def scene(f):
    # Parse only a fixed schema. No general-purpose traversal or extraction of replay files.
    e = zipfile._EndRecData(f)
    need(
        e
        and e[1] == e[2] == 0
        and e[3] == e[4]
        and 0 < e[4] <= 120000
        and 0 < e[5] <= 16 * M
        and 0 <= e[6]
        and e[5] + e[6] <= e[9],
        "scene_directory_limit",
    )
    f.seek(e[6])
    data = f.read(e[5])
    i = 0
    members = {}
    for _ in range(e[4]):
        (
            sig,
            _,
            _,
            flags,
            method,
            _,
            _,
            crc,
            csize,
            size,
            n,
            a,
            b,
            disk,
            _,
            mode,
            offset,
        ) = struct.unpack_from("<4s6H3I5H2I", data, i)
        need(
            sig == b"PK\1\2" and 0 < n <= 768 and not disk and not flags & 1,
            "invalid_member",
        )
        raw = data[i + 46 : i + 46 + n]
        i += 46 + n + a + b
        need(
            b"\\" not in raw
            and b"\0" not in raw
            and not raw.startswith(b"/")
            and b".." not in raw.split(b"/")
            and not re.match(b"^[a-zA-Z]:", raw)
            and stat.S_IFMT(mode >> 16) in (0, stat.S_IFREG, stat.S_IFDIR),
            "unsafe_member_path",
        )
        if raw == b"bev.json" or re.fullmatch(
            rb"assets/[0-9a-f]{64}/(manifest\.json|grid\.npz|(?:coverage|height|rgb)\.png)",
            raw,
        ):
            need(
                raw not in members
                and len(members) < 256
                and stat.S_IFMT(mode >> 16) in (0, stat.S_IFREG),
                "scene_member_limit",
            )
            members[raw] = (offset, csize, size, crc, flags, method)
    need(i == len(data))

    def read(path, cap):
        key = path.encode()
        need(key in members, "missing_scene_member")
        off, csize, size, crc, flags, method = members[key]
        need(
            0 < csize <= cap
            and 0 < size <= min(csize * 150, cap)
            and method in (0, 8)
            and not flags & ~0x806,
            "scene_member_limit",
        )
        f.seek(off)
        sig, _, fl, me, _, _, cc, packed, full, n, x = struct.unpack(
            "<4s5H3I2H", f.read(30)
        )
        need(
            (sig, fl, me, cc, packed, full)
            == (b"PK\3\4", flags, method, crc, csize, size)
            and f.read(n) == key
            and f.tell() + x + csize <= e[6],
            "member_mismatch",
        )
        f.seek(x, 1)
        raw = f.read(csize)
        if method == 8:
            z = zlib.decompressobj(-15)
            raw = z.decompress(raw, size + 1)
            need(z.eof and not z.unused_data, "scene_inflate")
        need(len(raw) == size and zlib.crc32(raw) == crc, "member_crc")
        return raw

    j = json.loads(read("bev.json", 16 * M))
    need(
        j["schema"] == "r10-bev-scene-v1"
        and isinstance(j["assets"], list)
        and 0 < len(j["assets"]) <= 16
        and len(set(j["assets"])) == len(j["assets"]),
        "unsupported_scene",
    )
    for key in j["assets"]:
        need(re.fullmatch("[0-9a-f]{64}", key), "invalid_asset")
    return read, j, e[4]


def grid(raw, s, m):
    # Read only two named numeric arrays. No arbitrary nested ZIP or np.load, no object arrays.
    z, files = worker.zip_entries(io.BytesIO(raw))
    need(len(files) <= 32, "grid_limit")
    x = s["x"]
    y = s["y"]
    w = s.get("width", 8)
    h = s.get("height", 8)
    need(x + w <= m["width"] and y + h <= m["height"], "out_of_range")
    out = {}
    for field, dtype in [("hits", "<u8"), ("zmax_m", "<f8")]:
        a = z.getinfo(field + ".npy")
        need(
            0 < a.file_size <= min(a.compress_size * 150, 48 * M)
            and a.compress_type in (0, 8),
            "grid_limit",
        )
        b = io.BytesIO(z.read(a))
        need(np.lib.format.read_magic(b) == (1, 0))
        shape, fort, dt = np.lib.format.read_array_header_1_0(b, max_header_size=1024)
        need(
            dt.str == dtype
            and not fort
            and shape == (m["height"], m["width"])
            and b.tell() + 8 * math.prod(shape) == a.file_size,
            "grid_mismatch",
        )
        v = np.frombuffer(b.getbuffer(), dtype, offset=b.tell()).reshape(shape)[
            y : y + h, x : x + w
        ]
        out[field] = [
            [
                None
                if not math.isfinite(i)
                else int(i)
                if field == "hits"
                else float(i)
                for i in row
            ]
            for row in v
        ]
        del v, b
    return dict(**out, x=x, y=y, width=w, height=h, orientation="native_row_column")


def bev(f, s):
    need(os.fstat(f.fileno()).st_size <= 32 * 1024 * M, "input_limit")
    read, j, count = scene(f)
    assets = []
    for key in j["assets"]:
        root = "assets/" + key + "/"
        m = json.loads(read(root + "manifest.json", M))
        need(
            m["id"] == key
            and all(
                type(m[k]) == int and 0 < m[k] <= 1000000 for k in ("width", "height")
            ),
            "invalid_asset",
        )
        desc = {
            k: m.get(k)
            for k in (
                "id",
                "width",
                "height",
                "bounds_m",
                "resolution_m",
                "frame",
                "cloud_count",
                "point_count",
                "occupied_cells",
                "pose_count",
                "z_range_m",
                "time_basis",
            )
        }
        deriv = m.get("source", {}).get("derivation", {})
        geom = deriv.get("geometry", {})
        desc.update(
            run_id=deriv.get("run_id"),
            run_json_sha256=deriv.get("run_json_sha256"),
            time_range_ns=m.get("time_range_ns"),
            calibration_sha256=m.get("calibration_sha256"),
            calibration_verified=m.get("calibration_files", {}).get("accuracy_verified")
            is True,
            method=geom.get("method"),
            algorithm_sha256=geom.get("build", {}).get("offline_mapper_sha256"),
            source_sha256=deriv.get("original", {}).get("sha256"),
            units="m",
            trajectory_points=len(m.get("trajectory", [])),
            layers=["hits", "zmax_m", "coverage", "height", "rgb"],
        )
        need(len(json.dumps(desc)) <= 3000)
        assets.append(desc)
        if s.get("asset_id") != key:
            continue
        if s["action"] == "roi":
            window = grid(read(root + "grid.npz", 16 * M), s, m)
            layer = s["layer"]
            need(layer in ("hits", "zmax_m"))
            values = np.asarray(window[layer], dtype=float)
            mask = np.isfinite(values)
            low = float(values[mask].min()) if mask.any() else None
            high = float(values[mask].max()) if mask.any() else None
            rgba = np.zeros((*mask.shape, 3), dtype="uint8")
            if mask.any():
                pix = ((values[mask] - low) / max(high - low, 1e-30) * 200 + 55).astype(
                    "uint8"
                )
                rgba[mask, 1] = pix
                rgba[mask, 2] = 255 - pix // 2
            factor = max(1, 256 // max(mask.shape))
            image = Image.fromarray(rgba).resize(
                (values.shape[1] * factor, values.shape[0] * factor),
                Image.Resampling.NEAREST,
            )
            return dict(
                asset=desc,
                layer=layer,
                minimum=low,
                maximum=high,
                valid=int(mask.sum()),
                region=[s[k] for k in ("x", "y", "width", "height")],
                **jpeg(image),
            )
        if s["action"] == "bev_window":
            return dict(asset=desc, window=grid(read(root + "grid.npz", 16 * M), s, m))
        if s["action"] == "bev_preview":
            layer = s.get("layer", "coverage")
            need(layer in ("height", "coverage", "rgb"))
            with Image.open(
                io.BytesIO(read(root + layer + ".png", 12 * M)), formats=["PNG"]
            ) as im:
                need(im.width * im.height <= 16000000, "image_limit")
                return dict(asset=desc, layer=layer, **jpeg(im))
    need(s["action"] == "bev_overview", "unknown_asset")
    return dict(
        schema=j["schema"],
        assets=assets,
        members=count,
        scope="fixed_scene_metadata_no_replay",
    )


def run(f, s, w):
    global worker
    worker = w
    if s["action"] == "asset_metadata":
        return metadata(f, s)
    if s["action"] == "sidecar":
        raw = f.read(65537)
        need(len(raw) < 65537)
        m = json.loads(raw)
        need(m["schema"] == "etc-origin-v1")
        target = m["target"]
        need(
            re.fullmatch("[0-9a-f]{64}", target["file_id"])
            and re.fullmatch(
                "[0-9]+:[0-9]+:-?[0-9]+:-?[0-9]+", target["expected_revision"]
            )
        )
        asset = {
            k: m.get(k)
            for k in (
                "run_id",
                "run_json_sha256",
                "time_basis",
                "time_range_ns",
                "units",
                "frame",
                "method",
                "calibration_sha256",
                "kind",
            )
        }
        asset.update(
            id=target["file_id"],
            target={k: target[k] for k in ("file_id", "expected_revision")},
        )
        need(len(json.dumps(asset)) < 2048)
        return dict(assets=[asset])
    if s["action"] == "compute":
        return calculate(f, s)
    if s["ext"] == "bev.zip":
        return bev(f, s)
    return geometry(f, s)


def calculate(f, s):
    import time

    pts, meta = vertices(f, s["ext"])
    need(
        len(pts) and np.isfinite(pts).all() and np.abs(pts).max() <= 1e20,
        "invalid_coordinates",
    )
    start = time.perf_counter()
    pts = pts.astype("f8", copy=False)
    pts, raw = select_points(pts, s)
    meta.update(
        raw, frame=None, calibration=None, coordinate_space="native_local_no_transform"
    )
    lo = pts.min(0)
    hi = pts.max(0)
    info = dict(
        **meta,
        points=len(pts),
        minimum=lo.tolist(),
        maximum=hi.tolist(),
        units="native_unspecified",
    )
    ids = b""
    if s["task"] == "point_statistics":
        info.update(mean=pts.mean(0).tolist(), std_population=pts.std(0).tolist())
    else:
        cols = ["xyz".index(k) for k in s["axes"]]
        n = s["resolution"]
        need(n in (16, 32, 64, 128, 256))

        def bins(k):
            if hi[k] == lo[k]:
                return np.zeros(len(pts), "uint32")
            return np.clip((pts[:, k] - lo[k]) / (hi[k] - lo[k]) * n, 0, n - 1).astype(
                "<u4"
            )

        cells = bins(cols[0]) + n * bins(cols[1])
        info.update(
            labels="axis0_column_axis1_row_min_inclusive_max_clamped",
            binning_ms=(time.perf_counter() - start) * 1000,
        )
        start = time.perf_counter()
        if s["backend"] == "cpu":
            hist = np.bincount(cells, minlength=n * n)
            info["kernel_ms"] = (time.perf_counter() - start) * 1000
            info["counts"] = hist.tolist()
        else:
            ids = cells.astype("<u2").tobytes()
    if s["task"] == "point_statistics":
        info["kernel_ms"] = (time.perf_counter() - start) * 1000
    # The parent validates the length, then feeds fixed-width cells into a separate CUDA process.
    head = json.dumps(info, allow_nan=False).encode()
    need(len(head) <= 1000000, "output_limit")
    sys.stdout.buffer.write(b"GRID" + struct.pack("<I", len(head)) + head + ids)
    raise SystemExit(0)
