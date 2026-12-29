"""Provide a single read-only fixture FD to the unmodified sandbox launcher."""
from pathlib import Path
import sys

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base / "ETC-ZSpace-RO-v1.7.1"))
import sandbox

with (base / "fixture.txt").open("rb") as src:
    result = sandbox.decode(src.fileno(), {"format": "text", "ext": "txt"})
assert result["records"] and "Offline sample only" in str(result["records"])
print("OK sandboxed text parser", flush=True)
