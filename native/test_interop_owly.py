"""python3 native/test_interop_owly.py --owly-root DIR [--opendrop-root DIR] on macOS.

Our requests against independent code, in memory only: no network or device I/O.
  owly      https://github.com/t4t5/owly at b611c3024924cf9fa20a048dfeaaafd3ce1e39c2 (MIT)
  OpenDrop  https://github.com/seemoo-lab/opendrop (GPL-3.0, only run here, never copied)
Builds in a new airalpha-interop.* directory in the project root and leaves it there. That
includes a cargo home with the crates from owly's Cargo.lock, which needs the network.
--cargo-home DIR takes them from an earlier one instead, offline.
"""
import argparse
import io
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

HERE = Path(__file__).resolve().parent
SOURCES = [HERE / f"{name}.c" for name in (
    "test_interop_owly", "discovery", "negotiation", "upload_http", "upload_reply", "snapshot",
    "playback", "upload")]

args = argparse.ArgumentParser()
args.add_argument("--owly-root", type=Path, required=True)
args.add_argument("--opendrop-root", type=Path)
args.add_argument("--cargo-home", type=Path)
args = args.parse_args()
owly = args.owly_root.resolve(strict=True)
tmp = Path(tempfile.mkdtemp(prefix="airalpha-interop.", dir=HERE.parent))
print(tmp, flush=True)


def run(*command, timeout=300, **more):
    return subprocess.run(command, check=True, timeout=timeout, cwd=tmp, **more)


def test_owly():
    (tmp / "Cargo.toml").write_text(f"""[package]
name = "interop"
version = "0.0.0"
edition = "2024"
[[bin]]
name = "interop"
path = '{HERE / "test_interop_owly.rs"}'
[dependencies]
owly-airdrop = {{ path = '{owly / "crates/owly-airdrop"}', default-features = false }}
[workspace]
""")
    shutil.copy(owly / "Cargo.lock", tmp)  # the versions owly was tested with
    for source in SOURCES:
        run("clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-fsanitize=undefined",
            "-fsanitize-trap=undefined", "-c", source)
    run("ar", "rcs", "libinterop.a", *(f"{s.stem}.o" for s in SOURCES))
    env = {**os.environ, "CARGO_TARGET_DIR": str(tmp / "target"),
           "CARGO_HOME": str((args.cargo_home or tmp / "cargo-home").resolve()),
           "RUSTFLAGS": f"-L {tmp} -l static=interop"}
    run("cargo", "build", "--release", "--quiet",
        *(["--offline"] if args.cargo_home else []), env=env)
    run(tmp / "target/release/interop", tmp)


def split(request):
    head, body = request.split(b"\r\n\r\n", 1)
    return head, body


def test_archive():
    """macOS bsdtar is libarchive, which OpenDrop extracts with."""
    _, rest = split((tmp / "upload").read_bytes())
    archive = b""
    while (size := int((line := rest.split(b"\r\n", 1))[0], 16)):
        archive += line[1][4:size]  # one stored dvzip block per chunk
        rest = line[1][size + 2:]
    (tmp / "archive").write_bytes(archive)
    names = run("bsdtar", "-tf", "archive", capture_output=True).stdout
    photo = run("bsdtar", "-xOf", "archive", "./DSC01234.JPG", capture_output=True).stdout
    assert names.split() in ([b"./", b"./DSC01234.JPG"], [b".", b"./DSC01234.JPG"]), names
    assert photo == (tmp / "photo").read_bytes()
    print("PASS libarchive")


def test_opendrop():
    # Its server needs none of these for /Discover, /Ask and refusing a content type.
    for name in ("libarchive", "libarchive.extract", "libarchive.read", "libarchive.entry",
                 "libarchive.ffi", "libarchive.write", "zeroconf", "ifaddr", "PIL"):
        sys.modules[name] = MagicMock()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.opendrop_root.resolve(strict=True)))
    from opendrop.server import AirDropServerHandler

    class Handler(AirDropServerHandler):
        config = SimpleNamespace(debug=False, record_data=None, computer_name="Receiver",
                                 computer_model="OpenDrop")

        def setup(self):
            self.rfile, self.wfile = self.request

        def finish(self):
            pass

        def log_message(self, *_):
            pass

    requests = [(tmp / part).read_bytes() for part in ("discover", "ask", "upload")]
    out = io.BytesIO()
    Handler((io.BytesIO(b"".join(requests)), out), ("memory", 0), None)
    rest, seen = out.getvalue(), []
    for _ in range(3):
        head, rest = split(rest)
        fields = dict(line.split(b": ", 1) for line in head.split(b"\r\n")[1:])
        size = int(fields[b"Content-Length"])
        seen.append(int(head.split()[1]))
        if size:
            assert plistlib.loads(rest[:size])["ReceiverComputerName"] == "Receiver"
        rest = rest[size:]
    # It implements only the older application/x-cpio, so a dvzip /Upload is refused.
    assert seen == [200, 200, 406], seen
    print("PASS OpenDrop accepts /Discover and /Ask, and has no dvzip")


test_owly()
test_archive()
if args.opendrop_root:
    test_opendrop()
print("PASS")
