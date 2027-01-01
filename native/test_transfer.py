"""Run with python3 native/test_transfer.py on macOS. No network or device I/O."""
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
SOURCES = [HERE / f for f in ("test_transfer.c", "transfer.c", "upload_http.c", "upload_reply.c",
                              "negotiation.c", "snapshot.c", "playback.c", "upload.c")]

with tempfile.TemporaryDirectory() as tmp:
    flags = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2"]
    for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                                "-fno-sanitize-recover=all"])):
        print(name, flush=True)
        exe = Path(tmp, name)
        subprocess.run([*flags, *extra, *SOURCES, "-o", exe], check=True)
        subprocess.run([exe], check=True, timeout=60)
    obj = Path(tmp, "transfer.o")
    subprocess.run([*flags, "--target=aarch64-unknown-linux-gnu", "-ffreestanding",
                    "-nostdlibinc", "-fPIC", "-c", HERE / "transfer.c", "-o", obj], check=True)
    head = obj.read_bytes()[:20]  # ELF64, little endian, EM_AARCH64
    assert head[:6] == b"\x7fELF\x02\x01" and head[18:20] == b"\xb7\x00"
    print("PASS AArch64 ELF object compiled, not linked or run")
    print(subprocess.run(["nm", "-g", obj], check=True, capture_output=True, text=True).stdout)
