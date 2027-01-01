"""Run with python3 native/test_photo_transfer.py on macOS. No network or device I/O."""
import plistlib
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
SOURCES = [HERE / f for f in ("test_photo_transfer.c", "photo_transfer.c", "transfer.c",
                              "upload_http.c", "upload_reply.c", "negotiation.c", "snapshot.c",
                              "playback.c", "upload.c")]
SIZE = 140000
JPEG = b"\xff\xd8" + bytes((i * 31 + (i >> 8)) & 255 for i in range(2, SIZE))

def check_requests(ask, upload):
    """Decode both requests independently of the C code."""
    head, body = ask.split(b"\r\n\r\n", 1)
    assert head.startswith(b"POST /Ask ")
    [file] = plistlib.loads(body)["Files"]
    assert file["FileName"] == "DSC01234.JPG" and file["FileBomPath"] == "./DSC01234.JPG"
    assert file["FileSize"] == SIZE

    head, rest = upload.split(b"\r\n\r\n", 1)
    assert head.startswith(b"POST /Upload ")
    fields = dict(line.split(b": ", 1) for line in head.split(b"\r\n")[1:])
    assert fields[b"TransferID"] == b"01234567-89ab-4def-8123-456789ABCDEF"
    archive, total = b"", 0
    while True:
        line, rest = rest.split(b"\r\n", 1)
        size = int(line, 16)
        chunk, end, rest = rest[:size], rest[size:size+2], rest[size+2:]
        assert end == b"\r\n"
        if not size:
            break
        assert chunk[0] == 0x80 and int.from_bytes(chunk[1:4], "big") == size - 4
        archive += chunk[4:]
        total += size
    assert not rest and int(fields[b"TotalBytes"]) == SIZE
    at, found = 0, []
    while True:
        h = archive[at:at+76]
        assert h[:6] == b"070707"
        name_size, size = int(h[59:65], 8), int(h[65:76], 8)
        name = archive[at+76:at+76+name_size-1]
        at += 76 + name_size
        if name == b"TRAILER!!!":
            break
        found.append((name, archive[at:at+size]))
        at += size
    assert found == [(b".", b""), (b"./DSC01234.JPG", JPEG)]
    assert total > SIZE
    print(f"PASS FileSize {file['FileSize']} and TotalBytes are the JPEG, the dvzip body has {total}")

with tempfile.TemporaryDirectory() as tmp:
    flags = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2"]
    for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                                "-fno-sanitize-recover=all"])):
        print(name, flush=True)
        exe, ask, upload = (Path(tmp, name + s) for s in ("", ".ask", ".upload"))
        subprocess.run([*flags, *extra, *SOURCES, "-o", exe], check=True)
        subprocess.run([exe, ask, upload], check=True, timeout=60)
        check_requests(ask.read_bytes(), upload.read_bytes())
