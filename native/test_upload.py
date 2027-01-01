"""Run with python3 native/test_upload.py on macOS. No network or device I/O."""
import ctypes as c
import subprocess
import tempfile
from pathlib import Path

callback = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_void_p, c.c_size_t)
name = b"DSC01234.JPG"

def check(size, fail=None):
    photo = (bytes(range(256)) * ((size+255)//256))[:size]
    body = bytearray()
    offset = 0

    @callback
    def read(_, dst, n):
        nonlocal offset
        if fail == "read" or offset+n > size:
            return -1
        c.memmove(dst, photo[offset:offset+n], n)
        offset += n
        return 0

    @callback
    def write(_, src, n):
        if fail == "write" and len(body) > 200:
            return -1
        body.extend(c.string_at(src, n))
        return 0

    rc = lib.aa_upload(name, size, None, read, write)
    if fail:
        assert rc != 0 and offset < size
        return
    assert rc == 0 and offset == size and len(body) == lib.aa_body_size(name, size)
    archive = bytearray()
    i = 0
    while i < len(body):
        tag = int.from_bytes(body[i:i+4], "big")
        n = tag & 0x7fffffff
        assert tag >> 31 and 0 < n <= 131072
        i += 4
        assert i+n == len(body) or n == 131072
        archive.extend(body[i:i+n])
        i += n
    assert i == len(body) and len(archive) % 512 == 0
    assert b"TRAILER!!!\0" in archive[-600:]
    result = subprocess.run(["/usr/bin/tar", "-xOf", "-", "./DSC01234.JPG"],
                            input=archive, capture_output=True, check=True)
    assert result.stdout == photo

with tempfile.TemporaryDirectory() as tmp:
    dylib = Path(tmp) / "upload.dylib"
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                    "-dynamiclib", Path(__file__).with_name("upload.c"), "-o", dylib], check=True)
    lib = c.CDLL(str(dylib))
    lib.aa_body_size.argtypes = [c.c_char_p, c.c_uint64]
    lib.aa_body_size.restype = c.c_uint64
    lib.aa_upload.argtypes = [c.c_char_p, c.c_uint64, c.c_void_p, callback, callback]
    for bad in (None, b"", b"../x.jpg", b"file.ARW", b"x"*58+b".jpg"):
        assert not lib.aa_body_size(bad, 1)
    assert not lib.aa_body_size(name, 0)
    assert not lib.aa_body_size(name, 1<<33)
    for size in (1, 256, 257, 130816, 130817, 131072, 12_000_000):
        check(size)
    check(131072, "read")
    check(131072, "write")
    print("PASS: 7 archive round trips, 7 invalid inputs, 2 I/O errors")
