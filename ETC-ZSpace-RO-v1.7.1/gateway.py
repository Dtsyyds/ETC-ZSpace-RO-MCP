"""Local parent. Anonymous pipes only. No listening endpoint or credential inheritance."""

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import content_types as ct
import sandbox
import research
import source_ro as src
import team_catalog as tc


def handle(request):
    if request["method"] in research.NAMES:
        return research.dispatch(request["method"], request["args"])
    if request["method"] == "sensor_sample":
        from sensor_access import sample

        return sample(request["args"])
    with src.root() as base:
        args = request["args"]
        row = ct.file_row(base[1], args)
        spec = ct.spec(row)
        fmt = spec["format"]
        if request["method"] == "media_preview" and fmt in ct.VIDEO | {"image", "pdf"}:
            spec.update(preview=True)
            keys = ("time_ms", "page")
        elif request["method"] == "read_content" and (
            fmt == "gz" or (fmt == "zip" and args.get("member_id"))
        ):
            spec.update(range=True)
            keys = ("member_id", "offset", "length", "encoding")
        else:
            raise tc.Problem("not_previewable")
        spec.update({k: args[k] for k in keys if k in args})
        with src.opened_marker(base, row) as (fd, _):
            return sandbox.decode(fd, spec)["data"]


def run(cmd):
    rx, tx = os.pipe()
    back, send = os.pipe()
    env = dict(
        HOME=str(Path(__file__).resolve().parent / "tmp"),
        LANG="C.UTF-8",
        PATH="/usr/bin:/bin",
        ETC_RO_IN=str(back),
        ETC_RO_OUT=str(tx),
    )
    with subprocess.Popen(cmd, pass_fds=(back, tx), env=env, cwd="/") as p:
        os.close(tx)
        os.close(back)
        with os.fdopen(rx, "rb") as source, os.fdopen(send, "wb") as dest:
            while raw := source.readline(8193):
                if len(raw) > 8192:
                    break
                nonce = None
                try:
                    request = json.loads(raw)
                    nonce = request["nonce"]
                    reply = {"result": handle(request)}
                except src.Refused as exc:
                    import re

                    code = str(exc).split(" ", 1)[0]
                    reply = {
                        "error": code
                        if re.fullmatch("[a-z0-9_]{1,48}", code)
                        else "source_refused"
                    }
                except Exception as exc:
                    reply = {"error": tc.error_code(exc)}
                try:
                    reply["nonce"] = nonce
                    payload = json.dumps(
                        reply, ensure_ascii=False, allow_nan=False
                    ).encode()
                    dest.write(
                        (
                            payload
                            if len(payload) <= 110000
                            else b'{"error":"output_limit"}'
                        )
                        + b"\n"
                    )
                    dest.flush()
                except BrokenPipeError:
                    break
        return p.wait()


if __name__ == "__main__":
    if sys.argv[1:] != ["--stdio"]:
        sys.exit(2)
    sys.exit(
        run(
            [
                sys.executable,
                "-I",
                "-B",
                str(Path(__file__).with_name("etc_zspace_mcp.py")),
                "--stdio",
            ]
        )
    )
