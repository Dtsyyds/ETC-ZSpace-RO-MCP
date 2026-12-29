"""Single-use decoder. Only stdin is the validated regular file, never a pathname."""

import base64
import codecs
import csv
import ctypes
import errno
import hashlib
import io
import json
import os
import posixpath
import re
import resource
import stat
import sys
import zipfile
import zlib

from defusedxml import ElementTree as ET

M = 1024**2
MAX_TEXT = 4 * M
MAX_ARCHIVE = 128 * M
MAX_RATIO = 150
MAX_MEMBERS = 4096
MAX_RECORDS = 30000


class Refusal(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Refusal(code)


def restrict():
    resource.setrlimit(resource.RLIMIT_AS, (1024 * M, 1024 * M))
    resource.setrlimit(resource.RLIMIT_CPU, (6, 7))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    # No further process creation, exec, networking, or namespace operations.
    sec = ctypes.CDLL("libseccomp.so.2")
    sec.seccomp_init.restype = ctypes.c_void_p
    ctx = ctypes.c_void_p(sec.seccomp_init(0x7FFF0000))
    require(ctx, "sandbox_error")
    for name in "socket socketpair connect bind listen accept execve execveat fork vfork clone clone3 unshare setns ptrace mount umount2 bpf io_uring_setup".split():
        num = sec.seccomp_syscall_resolve_name(name.encode())
        require(
            num >= 0 and sec.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, num, 0) == 0, "sandbox_error"
        )
    require(sec.seccomp_load(ctx) == 0, "sandbox_error")
    sec.seccomp_release(ctx)


def decode(raw):
    for bom, enc in [
        (codecs.BOM_UTF8, "utf-8-sig"),
        (codecs.BOM_UTF16_LE, "utf-16"),
        (codecs.BOM_UTF16_BE, "utf-16"),
    ]:
        if raw.startswith(bom):
            return raw.decode(enc), enc
    require(b"\0" not in raw, "binary_or_unknown_encoding")
    for enc in ("utf-8", "gb18030"):
        try:
            return raw.decode(enc), enc
        except UnicodeError:
            pass
    raise Refusal("unknown_encoding")


def add(text, **where):
    global length
    require(isinstance(text, str), "malformed")
    text.encode("utf-8")
    length += len(text)
    require(length <= 2 * M, "text_limit")
    for pos in range(0, max(1, len(text)), 3000):
        require(len(records) < MAX_RECORDS, "record_limit")
        records.append(dict(text=text[pos : pos + 3000], start_char=pos, **where))


def plain(raw, ext, **loc):
    text, encoding = decode(raw)
    if ext == "json":
        json.loads(text)
    if ext in ("csv", "tsv"):
        for i, cells in enumerate(
            csv.reader(
                io.StringIO(text, newline=""), delimiter="," if ext == "csv" else "\t", strict=True
            ),
            1,
        ):
            require(len(cells) <= 1024, "column_limit")
            add("\t".join(cells), record=i, **loc)
    else:
        for i, line in enumerate(text.splitlines(), 1):
            if ext == "jsonl" and line.strip():
                json.loads(line)
            add(line, **({"record": i} if ext == "jsonl" else {"line": i}), **loc)
    return encoding


def zip_entries(f):
    # Check size and count of central directory before allocating ZipInfo objects.
    end = zipfile._EndRecData(f)
    require(end, "corrupt_zip")
    require(end[4] <= MAX_MEMBERS and end[5] <= 4 * M, "archive_directory_limit")
    z = zipfile.ZipFile(f)
    entries = z.infolist()
    require(len(entries) <= MAX_MEMBERS, "archive_directory_limit")
    seen = set()
    for x in entries:
        name = x.filename
        require(
            name == x.orig_filename
            and len(name) <= 768
            and not re.match("^[A-Za-z]:", name)
            and "\\" not in name
            and all(p not in ("", ".", "..") for p in name.removesuffix("/").split("/"))
            and all(ord(c) >= 32 for c in name)
            and name not in seen,
            "unsafe_member_path",
        )
        seen.add(name)
        mode = stat.S_IFMT(x.external_attr >> 16)
        require(mode in (0, stat.S_IFDIR if x.is_dir() else stat.S_IFREG), "unsafe_member_type")
        require(not x.flag_bits & 1, "encrypted")
    return z, entries


def document(f, ext):
    z, entries = zip_entries(f)
    require(sum(x.file_size for x in entries) <= MAX_ARCHIVE, "archive_total_limit")
    require(
        all(x.file_size <= max(1, x.compress_size) * MAX_RATIO for x in entries), "archive_ratio_limit"
    )

    def xml(path):
        require(z.getinfo(path).file_size <= 12 * M, "xml_limit")
        return ET.fromstring(z.read(path), forbid_dtd=True)

    def texts(el, sep=""):
        return sep.join(x.text or "" for x in el.iter() if x.tag.endswith("}t"))

    def ordered(base, name, tag, sub):
        rels = {
            r.attrib["Id"]: r.attrib["Target"]
            for r in xml(f"{base}/_rels/{name}.xml.rels")
            if r.get("TargetMode", "Internal") == "Internal"
        }
        for el in xml(f"{base}/{name}.xml").findall(".//{*}" + tag):
            rid = next(x for k, x in el.attrib.items() if k.endswith("}id"))
            target = rels[rid]
            path = posixpath.normpath(posixpath.join("/" + base, target)).lstrip("/")
            require(path.startswith(f"{base}/{sub}/") and path.endswith(".xml"), "bad_relationship")
            yield el.get("name"), xml(path)

    if ext == "docx":
        para = table = 0
        for el in xml("word/document.xml").find("{*}body"):
            if el.tag.endswith("}p"):
                para += 1
                add(texts(el), paragraph=para)
            elif el.tag.endswith("}tbl"):
                table += 1
                for row, tr in enumerate(el.findall("{*}tr"), 1):
                    for col, cell in enumerate(tr.findall("{*}tc"), 1):
                        add(
                            "\n".join(texts(p) for p in cell.findall("{*}p")),
                            table=table,
                            row=row,
                            column=col,
                        )
        return dict(paragraphs=para, tables=table)
    if ext == "pptx":
        n = 0
        for n, (_, el) in enumerate(ordered("ppt", "presentation", "sldId", "slides"), 1):
            add("\n".join(texts(p) for p in el.findall(".//{*}p")), slide=n)
        require(n, "no_slides")
        return dict(slides=n)
    strings = (
        [texts(x) for x in xml("xl/sharedStrings.xml")]
        if "xl/sharedStrings.xml" in z.namelist()
        else []
    )
    sheets = []
    for name, el in ordered("xl", "workbook", "sheet", "worksheets"):
        sheets.append(name)
        for cell in el.findall(".//{*}sheetData/{*}row/{*}c"):
            ref = cell.attrib["r"]
            v = cell.find("{*}v")
            formula = cell.find("{*}f")
            val = v.text if v is not None else None
            if cell.get("t") == "s":
                require(0 <= int(val) < len(strings), "bad_shared_string")
                val = strings[int(val)]
            if cell.get("t") == "inlineStr":
                val = texts(cell)
            if formula is not None:
                expr = "=" + formula.text if formula.text else None
                require(len(expr or "") + len(val or "") <= 3000, "cell_limit")
                add(
                    (expr or "") + " " + (val or ""),
                    sheet=name,
                    cell=ref,
                    formula=expr,
                    cached_value=val,
                )
            else:
                add(val or "", sheet=name, cell=ref)
    require(sheets, "no_sheets")
    return dict(sheets=sheets)


NESTED = (
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".xz",
    ".bz2",
    ".rar",
    ".7z",
    ".jar",
    ".docx",
    ".xlsx",
    ".pptx",
)


def nested(raw):
    return (
        raw.startswith(
            (b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"7z\xbc\xaf", b"Rar!", b"BZh", b"\xfd7zXZ")
        )
        or raw[257:262] == b"ustar"
    )


def archive(f, spec):
    z, entries = zip_entries(f)
    members = []
    partial = 0
    total = sum(x.file_size for x in entries)
    for x in entries:
        if x.is_dir():
            continue
        name = x.filename
        mid = hashlib.sha256((spec["identity"] + "\0" + name).encode()).hexdigest()
        token = dict(member_id=mid, name=name, bytes=x.file_size, compressed=x.compress_size)
        members.append(token)
        reason = None
        if name.casefold().endswith(NESTED):
            reason = "nested_archive"
        elif total > MAX_ARCHIVE:
            reason = "archive_total_limit"
        elif x.file_size > MAX_RATIO * max(1, x.compress_size):
            reason = "archive_ratio_limit"
        elif x.file_size > MAX_TEXT:
            reason = "member_size_limit"
        elif x.compress_type not in (0, 8):
            reason = "compression_unsupported"
        if spec.get("member_id"):
            if spec["member_id"] != mid:
                continue
            require(not reason, reason)
            raw = z.read(x)
            require(not nested(raw), "nested_archive")
            return get_range(raw, spec, member=token)
        if not reason and name.lower().endswith(
            (
                ".txt",
                ".md",
                ".csv",
                ".json",
                ".jsonl",
                ".log",
                ".py",
                ".cpp",
                ".h",
                ".yaml",
                ".xml",
                ".rst",
                ".c",
                ".ini",
            )
        ):
            if length > 750000 or len(records) > 15000 or x.file_size > 256 * 1024:
                reason = "member_index_budget"
            else:
                raw = z.read(x)
                try:
                    require(not nested(raw), "nested_archive")
                    text, enc = decode(raw)
                    if text.count("\n") > 5000:
                        raise Refusal("member_index_budget")
                    for i, line in enumerate(text.splitlines(), 1):
                        add(line, line=i, member_id=mid, member=name)
                    token["encoding"] = enc
                except (Refusal, UnicodeError) as e:
                    reason = str(e) if isinstance(e, Refusal) else "unknown_encoding"
        elif not reason:
            reason = "unindexed_member_type"
        if reason:
            partial += 1
            token["index_skip"] = reason
    require(not spec.get("member_id"), "unknown_member")
    return dict(
        members=members, member_count=len(members), unindexed_members=partial, expanded_bytes=total
    )


def get_range(raw, spec, **loc):
    off = spec.get("offset", 0)
    limit = spec.get("length", 4096)
    require(0 <= off <= len(raw) and 1 <= limit <= 16384, "range_out_of_bounds")
    end = min(len(raw), off + limit)
    if spec.get("encoding") == "base64":
        enc = "base64"
        data = base64.b64encode(raw[off:end]).decode()
    else:
        _, enc = decode(raw)
        try:
            dec = codecs.getincrementaldecoder(enc)()
            data = dec.decode(raw[off:end], final=end == len(raw))
            end -= len(dec.getstate()[0])
            require(end > off or end == len(raw), "increase_read_length")
        except UnicodeError:
            raise Refusal("invalid_text_offset") from None
    return dict(
        data=data,
        encoding=enc,
        offset=off,
        next_offset=end if end < len(raw) else None,
        range_source_bytes=len(raw),
        **loc,
    )


def render(image, **meta):
    from PIL import Image

    image.thumbnail((480, 480), Image.Resampling.LANCZOS)
    for quality in (80, 60, 40, 25):
        buf = io.BytesIO()
        image.convert("RGB").save(buf, "JPEG", quality=quality)
        if buf.tell() <= 62000:
            return dict(
                image=base64.b64encode(buf.getvalue()).decode(), preview_size=image.size, **meta
            )
    raise Refusal("preview_limit")


def media(f, fmt, spec):
    from PIL import Image, ImageOps

    Image.MAX_IMAGE_PIXELS = 24_000_000
    if fmt == "image":
        im = Image.open(f, formats=["JPEG", "PNG", "WEBP", "GIF", "BMP", "TIFF"])
        require(im.width * im.height <= 24_000_000, "pixel_limit")
        meta = dict(width=im.width, height=im.height, codec=im.format)
        im.load()
        return render(ImageOps.exif_transpose(im), **meta) if spec.get("preview") else meta
    import av

    def deny(*args):
        raise PermissionError()

    with av.open(
        f,
        mode="r",
        format="mov" if fmt in ("mp4", "mov", "m4v") else ("avi" if fmt == "avi" else "matroska"),
        options={"protocol_whitelist": "pipe", "enable_drefs": "0"},
        io_open=deny,
    ) as video:
        stream = video.streams.video[0]
        stream.codec_context.thread_count = 1
        require(
            0 < stream.codec_context.width * stream.codec_context.height <= 16_000_000, "pixel_limit"
        )
        dur = (
            round(stream.duration * stream.time_base * 1000)
            if stream.duration
            else (round(video.duration / 1000) if video.duration else None)
        )
        meta = dict(
            width=stream.codec_context.width,
            height=stream.codec_context.height,
            duration_ms=dur,
            fps=float(stream.average_rate or 0),
            codec=stream.codec_context.name,
        )
        if not spec.get("preview"):
            return meta
        ms = spec.get("time_ms", 0)
        require(dur is None or ms < dur, "time_out_of_bounds")
        origin = stream.start_time or 0
        video.seek(origin + int(ms / 1000 / stream.time_base), stream=stream, backward=True)
        chosen = None
        for i, frame in enumerate(video.decode(stream)):
            require(i < 600, "frame_budget")
            if frame.pts is None:
                continue
            stamp = round(float((frame.pts - origin) * stream.time_base * 1000), 3)
            if stamp > ms and chosen:
                break
            chosen = (frame, stamp)
            if stamp >= ms:
                break
        require(chosen, "frame_unavailable")
        return render(chosen[0].to_image(threads=1), requested_ms=ms, actual_ms=chosen[1], **meta)


def pdf(raw, spec):
    import pymupdf as fitz

    fitz.TOOLS.mupdf_display_errors(False)
    fitz.TOOLS.mupdf_display_warnings(False)
    require(b"%PDF-" in raw[:1024], "corrupt_pdf")
    with fitz.open(stream=raw, filetype="pdf") as doc:
        require(not doc.needs_pass, "encrypted")
        require(0 < len(doc) <= 600, "page_limit")
        if spec.get("preview"):
            from PIL import Image

            p = spec.get("page", 1)
            require(1 <= p <= len(doc), "page_out_of_bounds")
            page = doc[p - 1]
            scale = 480 / max(page.rect.width, page.rect.height)
            pix = page.get_pixmap(
                matrix=fitz.Matrix(scale, scale), alpha=False, annots=False, colorspace=fitz.csRGB
            )
            return render(Image.frombytes("RGB", (pix.width, pix.height), pix.samples), page=p)
        # Large manuals can exhaust the CPU limit in PyMuPDF's layout sort.
        # Keep each page intact and use the embedded order for long documents.
        layout_sort = len(doc) < 400
        ocr = []
        for i, page in enumerate(doc, 1):
            text = page.get_text("text", sort=layout_sort).strip()
            if not text:
                ocr.append(i)
            add(text, page=i, needs_ocr=not bool(text))
        return dict(
            pages=len(doc),
            needs_ocr_pages=ocr,
            text_order="layout" if layout_sort else "embedded",
        )


def run(f, spec):
    fmt = spec["format"]
    if fmt=="spatial":
        sys.path.insert(0,"/")
        import spatial
        return spatial.run(f,spec,sys.modules[__name__])
    size = os.fstat(f.fileno()).st_size
    require(
        size
        <= (
            32 * 1024 * M
            if fmt in ("zip", "gz")
            else 128 * M
            if fmt in ("mov", "mp4", "avi", "mkv", "webm", "m4v")
            else 64 * M
        ),
        "input_limit",
    )
    if fmt == "zip":
        return archive(f, spec)
    if fmt == "gz":
        # Bounded prefix for large single streams. Never infer the total or
        # claim CRC success from a prefix. A detected second stream is refused.
        prefix = size > MAX_TEXT
        compressed = f.read(min(size, MAX_TEXT))
        d = zlib.decompressobj(31)
        raw = d.decompress(compressed, (M if prefix else MAX_TEXT) + 1)
        consumed = len(compressed) - len(d.unconsumed_tail) - len(d.unused_data)
        require(len(raw) <= max(1, consumed) * MAX_RATIO, "archive_ratio_limit")
        require(not d.unused_data and not (d.eof and prefix), "gzip_multistream")
        require(prefix or (len(raw) <= MAX_TEXT and d.eof), "gzip_limit_or_incomplete")
        require(not nested(raw), "nested_archive")
        if prefix:
            raw = raw[:M]
        meta = dict(
            single_stream=True,
            prefix_only=prefix,
            crc_verified=bool(d.eof),
            available_bytes=len(raw),
            expanded_bytes=None if prefix else len(raw),
        )
        if spec.get("range"):
            out = get_range(raw, spec)
            out.pop("range_source_bytes")
            return dict(**out, **meta)
        try:
            enc = plain(raw, "txt", stream=1)
        except (UnicodeError, Refusal):
            records.clear()
            return dict(**meta, binary_stream=True)
        return dict(**meta, encoding=enc)
    if fmt == "pdf":
        return pdf(f.read(), spec)
    if fmt in ("docx", "xlsx", "pptx"):
        return document(f, fmt)
    if fmt == "text":
        require(size <= MAX_TEXT, "input_limit")
        return dict(encoding=plain(f.read(), spec["ext"]), syntax=spec["ext"])
    return media(f, fmt, spec)


if __name__ == "__main__":
    records = []
    length = 0
    spec = json.loads(sys.argv[1])
    try:
        restrict()
        with os.fdopen(0, "rb", closefd=False) as f:
            data = run(f, spec)
        result = json.dumps(
            dict(data=data, records=records), ensure_ascii=False, allow_nan=False
        ).encode()
        require(len(result) <= 6 * M, "output_limit")
    except Refusal as exc:
        result = json.dumps(dict(error=str(exc))).encode()
    except MemoryError:
        result = b'{"error":"memory_limit"}'
    except Exception:
        result = json.dumps(dict(error="corrupt_" + spec["format"])).encode()
    sys.stdout.buffer.write(result)
