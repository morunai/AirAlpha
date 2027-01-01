"""Run with python3 native/test_photo_file.py on macOS. Synthetic files only, no network
or device I/O. Works in a new private airalpha-photo-file.* directory in the project root
and leaves it there. The verified source part needs Homebrew openssl@3."""
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
BUILD = Path(tempfile.mkdtemp(prefix="airalpha-photo-file.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD)}
FLAGS = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror"]
DATA = hashlib.shake_256(b"airalpha photo file").digest(5 * 16384 + 123)

def run(*args, timeout):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=BUILD)

def make_media(base):
    media = base / "media"
    (media / "DCIM/100MSDCF").mkdir(parents=True)
    (media / "DCIM/100MSDCF/DSC01234.JPG").write_bytes(DATA)
    (media / "change.jpg").write_bytes(DATA)
    for name in ("...", "..a.jpg", ".a.jpg", "a..jpg", "swap.jpg", "swap-file", "secret.jpg"):
        (media / name).write_bytes(b"x")
    (media / "secret.jpg").chmod(0)
    (media / "empty.jpg").touch()
    (media / "dir.jpg").mkdir()
    (media / "swapdir").mkdir()
    (base / "outside").mkdir()
    for outside in (base / "outside.jpg", base / "outside/outside.jpg",
                    media / "swapdir/outside.jpg"):
        outside.write_bytes(b"outside")
    for name, target in (("link.jpg", "../outside.jpg"), ("dangling.jpg", "nothing"),
                         ("inside.jpg", "DCIM/100MSDCF/DSC01234.JPG"), ("DCIMLINK", "DCIM"),
                         ("dirlink", "../outside"), ("DCIM/up", "../../outside"),
                         ("swap-link", "../outside.jpg"), ("swap-dirlink", "../outside")):
        (media / name).symlink_to(target)
    os.mkfifo(media / "fifo.jpg")
    os.mkfifo(media / "swap-fifo")
    return media

print("build directory:", BUILD, flush=True)
sources = [HERE / f for f in ("test_photo_file.c", "playback.c", "upload.c")]
if (SSL / "lib/libcrypto.dylib").exists():
    sources += ["-DWITH_VERIFIED", "-I", SSL / "include", HERE / "verified_source.c",
                SSL / "lib/libcrypto.dylib"]
else:
    print("SKIP verified source: no Homebrew openssl@3", flush=True)
# The module on its own, as a library would contain it.
run(*FLAGS, "-O2", "-c", HERE / "photo_file.c", "-o", BUILD / "photo_file.o", timeout=60)
for name, extra in (("plain", ["-O2"]),
                    ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                               "-fstack-protector-all"])):
    print(name, flush=True)
    base = BUILD / (name + "-files")
    base.mkdir()
    media = make_media(base)
    run(*FLAGS, *extra, *sources, "-o", BUILD / name, timeout=60)
    run(BUILD / name, media, timeout=20) # a blocking FIFO open would end here
