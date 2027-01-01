"""Run with python3 native/test_snapshot.py on macOS. Local temp files only."""
import ctypes as c
import subprocess
import tempfile
from pathlib import Path

P, U32, U64, I = c.c_void_p, c.c_uint32, c.c_uint64, c.c_int

class Record(c.Structure):
    _fields_ = [("type", U32), ("primary", c.c_char*264), ("secondary", c.c_char*264)]

CURRENT = c.CFUNCTYPE(U32, P)
LOOKUP = c.CFUNCTYPE(I, P, U32, c.POINTER(Record))
OPEN = c.CFUNCTYPE(I, P, c.c_char_p, c.POINTER(P), c.POINTER(U64))
READ = c.CFUNCTYPE(I, P, P, P, c.c_size_t)
CLOSE = c.CFUNCTYPE(None, P, P)
SINK = c.CFUNCTYPE(I, P, P, c.c_size_t)

class Platform(c.Structure):
    _fields_ = [("current", CURRENT), ("lookup", LOOKUP), ("open", OPEN),
                ("read", READ), ("close", CLOSE)]

class Photo(c.Structure):
    _fields_ = [("platform", P), ("ctx", P), ("file", P),
                ("bytes", U64), ("body_bytes", U64), ("name", c.c_char*64)]

class Snapshot(c.Structure):
    _fields_ = [("data", P), ("bytes", U64), ("body_bytes", U64), ("name", c.c_char*64)]

OK, ARGUMENT, TRANSFER, SPACE = 0, -1, -6, -7
UID, GUARD = 0x1234, 64

class Card:
    """An opened photo over a real file, and a RAM buffer followed by guard bytes."""
    def __init__(self, path):
        self.reads, self.opens, self.closes, self.calls = [], 0, 0, 0
        self.read_rc = 0

        def current(_):
            self.calls += 1
            return UID

        def lookup(_, uid, out):
            self.calls += 1
            out[0].type, out[0].primary = 1, str(path).encode()
            return 0

        def open_(_, name, file, size):
            self.calls += 1
            self.opens += 1
            self.file = open(name, "rb")
            file[0], size[0] = 1, path.stat().st_size
            return 0

        def read(_, file, dst, n):
            self.calls += 1
            self.reads.append(n)
            data = self.file.read(n)
            c.memmove(dst, data, len(data))
            return self.read_rc if len(data) == n else -1

        def close(_, file):
            self.calls += 1
            self.closes += 1
            self.file.close()

        self.platform = Platform(CURRENT(current), LOOKUP(lookup), OPEN(open_),
                                 READ(read), CLOSE(close))
        self.photo, self.shot = Photo(), Snapshot()
        c.memset(c.byref(self.shot), 0xff, c.sizeof(self.shot))
        assert lib.aa_photo_open(c.byref(self.platform), None, UID, c.byref(self.photo)) == OK

    def take(self, capacity):
        self.ram = (c.c_uint8*(capacity+GUARD)).from_buffer(
            bytearray(b"\xa5"*(capacity+GUARD)))
        rc = lib.aa_snapshot_take(c.byref(self.photo), self.ram, capacity, c.byref(self.shot))
        assert bytes(self.ram)[capacity:] == b"\xa5"*GUARD
        return rc

    def send(self, fail_at=0):
        body, count = bytearray(), 0
        def sink(_, src, n):
            nonlocal count
            count += 1
            body.extend(c.string_at(src, n))
            return -1 if count == fail_at else 0
        return lib.aa_snapshot_upload(c.byref(self.shot), None, SINK(sink)), body

    def check_failed(self, reads):
        assert self.opens == self.closes == 1 and self.reads == reads
        assert not self.photo.file and bytes(self.shot) == bytes(c.sizeof(Snapshot))
        assert self.send() == (ARGUMENT, b"")

def unpack(body):
    archive, i = bytearray(), 0
    while i < len(body):
        n = int.from_bytes(body[i:i+4], "big") & 0x7fffffff
        archive += body[i+4:i+4+n]
        i += 4+n
    return subprocess.run(["/usr/bin/tar", "-xOf", "-", "./DSC01234.JPG"],
                          input=archive, capture_output=True, check=True).stdout

with tempfile.TemporaryDirectory() as tmp:
    here, root = Path(__file__).parent, Path(tmp)
    flags = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2"]
    dylib = root/"snapshot.dylib"
    subprocess.run(flags + ["-dynamiclib", here/"upload.c", here/"playback.c",
                            here/"snapshot.c", "-o", dylib], check=True)
    obj = root/"snapshot.o"
    subprocess.run(flags + ["--target=aarch64-none-elf", "-ffreestanding", "-c",
                            here/"snapshot.c", "-o", obj], check=True)
    header = obj.read_bytes()[:20]  # ELF64, little endian, EM_AARCH64
    assert header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\xb7\x00"

    lib = c.CDLL(str(dylib))
    lib.aa_photo_open.argtypes = [P, P, U32, P]
    lib.aa_snapshot_take.argtypes = [P, P, c.c_size_t, P]
    lib.aa_snapshot_upload.argtypes = [P, P, SINK]

    path = root/"DSC01234.JPG"
    original = b"\xff\xd8" + bytes(range(256))*1200 + b"\xff\xd9"
    size = len(original)

    # Exact fit and spare room. Afterwards the file is overwritten, then deleted.
    for capacity in (size, size+1000):
        path.write_bytes(original)
        card = Card(path)
        assert card.take(capacity) == OK
        assert card.reads == [size] and card.opens == card.closes == 1
        assert not card.photo.file and card.shot.data == c.addressof(card.ram)
        assert card.shot.bytes == size and card.shot.name == b"DSC01234.JPG"
        calls = card.calls
        for change in (lambda: path.write_bytes(b"\0"*size), path.unlink):
            change()
            rc, body = card.send()
            assert rc == OK and len(body) == card.shot.body_bytes
            assert unpack(body) == original
        # A failed sink leaves the copy usable for another attempt.
        assert card.send(fail_at=3)[0] == TRANSFER
        assert unpack(card.send()[1]) == original
        assert lib.aa_snapshot_upload(c.byref(card.shot), None, SINK()) == ARGUMENT
        assert card.calls == calls  # no platform call of any kind after the copy
        # The photo is already consumed, so it cannot be copied a second time.
        assert card.take(capacity) == ARGUMENT
        assert card.calls == calls and not card.shot.data

    path.write_bytes(original)
    for capacity in (0, size-1):
        card = Card(path)
        assert card.take(capacity) == SPACE
        assert bytes(card.ram) == b"\xa5"*(capacity+GUARD)
        card.check_failed(reads=[])

    card = Card(path)
    card.read_rc = -1  # the callback filled the buffer but reported an error
    assert card.take(size) == TRANSFER
    card.check_failed(reads=[size])
    card = Card(path)
    path.write_bytes(original[:100])  # shrank after open, so the read is short
    assert card.take(size) == TRANSFER
    card.check_failed(reads=[size])
    path.write_bytes(original)

    card = Card(path)
    assert lib.aa_snapshot_take(c.byref(card.photo), None, size, c.byref(card.shot)) == ARGUMENT
    card.check_failed(reads=[])
    card = Card(path)
    ram = (c.c_uint8*size)()
    assert lib.aa_snapshot_take(c.byref(card.photo), ram, size, None) == ARGUMENT
    assert card.closes == 1 and not card.reads and not card.photo.file
    assert lib.aa_snapshot_take(None, ram, size, c.byref(card.shot)) == ARGUMENT
    assert not card.shot.data
    assert lib.aa_snapshot_upload(None, None, SINK(lambda *_: 0)) == ARGUMENT
    print("PASS: 2 retained originals, 2 space, 2 read and 3 argument failures, ARM64 object")
