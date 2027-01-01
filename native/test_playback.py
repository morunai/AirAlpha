"""Run with python3 native/test_playback.py on macOS. Local temp files only."""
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

OK, ARGUMENT, RECORD, UNSUPPORTED, OPEN_FAILED, CHANGED, TRANSFER = 0, -1, -2, -3, -4, -5, -6
UID = 0x1234
JPG, ARW = "100MSDCF/DSC01234.JPG", "100MSDCF/DSC01234.ARW"

class Card:
    """Callbacks over real files, with the displayed photo under test control."""
    def __init__(self, primary="", secondary="", kind=1, lookup_rc=0, shown=UID, raw=None):
        self.shown, self.handles, self.opened, self.closed = shown, {}, [], 0

        def lookup(_, uid, out):
            assert uid == UID
            out[0].type = kind
            out[0].primary = str(root/primary).encode() if primary else b""
            out[0].secondary = str(root/secondary).encode() if secondary else b""
            if raw:
                c.memmove(c.byref(out[0], Record.primary.offset), raw, len(raw))
            return lookup_rc

        def open_(_, path, file, size):
            self.opened.append(Path(path.decode()).name)
            try:
                f = open(path, "rb")
            except OSError:
                return -1
            self.handles[len(self.opened)] = f
            file[0], size[0] = len(self.opened), Path(path.decode()).stat().st_size
            return 0

        def read(_, file, dst, n):
            data = self.handles[file].read(n)
            c.memmove(dst, data, len(data))
            return 0 if len(data) == n else -1

        def close(_, file):
            self.handles.pop(file).close()
            self.closed += 1

        self.platform = Platform(CURRENT(lambda _: self.shown), LOOKUP(lookup),
                                 OPEN(open_), READ(read), CLOSE(close))
        self.photo = Photo()

    def prepare(self, uid=UID):
        return lib.aa_photo_open(c.byref(self.platform), None, uid, c.byref(self.photo))

    def send(self, fail=False):
        body = bytearray()
        def sink(_, src, n):
            body.extend(c.string_at(src, n))
            return -1 if fail else 0
        return lib.aa_photo_upload(c.byref(self.photo), None, SINK(sink)), body

def unpack(body, name="DSC01234.JPG"):
    archive, i = bytearray(), 0
    while i < len(body):
        n = int.from_bytes(body[i:i+4], "big") & 0x7fffffff
        archive += body[i+4:i+4+n]
        i += 4+n
    return subprocess.run(["/usr/bin/tar", "-xOf", "-", "./"+name],
                          input=archive, capture_output=True, check=True).stdout

def rejected(card, rc, opened=0, uid=UID):
    assert card.prepare(uid) == rc
    assert not card.photo.file and not card.handles and len(card.opened) == opened
    assert card.send()[0] == ARGUMENT

with tempfile.TemporaryDirectory() as tmp:
    here, root = Path(__file__).parent, Path(tmp)
    dylib = root/"playback.dylib"
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-dynamiclib",
                    here/"upload.c", here/"playback.c", "-o", dylib], check=True)
    lib = c.CDLL(str(dylib))
    lib.aa_photo_open.argtypes = [P, P, U32, P]
    lib.aa_photo_upload.argtypes = [P, P, SINK]
    lib.aa_photo_close.argtypes = [P]
    lib.aa_photo_close.restype = None

    (root/"100MSDCF").mkdir()
    original = b"\xff\xd8" + bytes(range(256))*1200 + b"\xff\xd9"
    (root/JPG).write_bytes(original)
    (root/ARW).write_bytes(b"raw")
    (root/"100MSDCF/EMPTY.JPG").write_bytes(b"")

    # JPEG only, and RAW+JPEG with the JPEG in either position.
    for paths in ((JPG, ""), (JPG, ARW), (ARW, JPG)):
        card = Card(*paths)
        assert card.prepare() == OK
        assert card.opened == ["DSC01234.JPG"] and card.photo.name == b"DSC01234.JPG"
        assert card.photo.bytes == len(original)
        card.shown = 99  # Browsing on must not redirect or stop a prepared send.
        rc, body = card.send()
        assert rc == OK and len(body) == card.photo.body_bytes and unpack(body) == original
        assert card.closed == 1 and card.send()[0] == ARGUMENT

    for uid in (0, 0xffffffff):
        rejected(Card(JPG), ARGUMENT, uid=uid)
    rejected(Card(JPG, lookup_rc=-1), RECORD)
    rejected(Card(raw=b"x"*264), RECORD)
    for card in (Card(ARW), Card("100MSDCF/DSC01234.HIF"), Card(), Card(JPG, kind=4),
                 Card("100MSDCF/bad name.JPG")):
        rejected(card, UNSUPPORTED)
    rejected(Card("100MSDCF/EMPTY.JPG"), UNSUPPORTED, opened=1)
    rejected(Card("100MSDCF/MISSING.JPG"), OPEN_FAILED, opened=1)
    for shown in (0, 99):  # left playback, or moved to another photo
        rejected(Card(JPG, shown=shown), CHANGED, opened=1)

    card = Card(JPG)
    assert card.prepare() == OK
    assert card.send(fail=True)[0] == TRANSFER and card.closed == 1
    card = Card(JPG)
    assert card.prepare() == OK
    (root/JPG).write_bytes(original[:100])  # file shrank after its size was announced
    assert card.send()[0] == TRANSFER and card.closed == 1
    (root/JPG).write_bytes(original)
    card = Card(JPG)
    assert card.prepare() == OK
    lib.aa_photo_close(c.byref(card.photo))
    lib.aa_photo_close(c.byref(card.photo))
    assert card.closed == 1

    # A record is two 264-byte paths, so 263 characters is the longest legal one.
    def record(primary=b"", secondary=b""):
        return Card(raw=primary.ljust(264, b"\0") + secondary.ljust(264, b"\0"))
    def padded(name, length):  # repeated slashes still resolve to the same file
        return bytes(root) + b"/"*(length - len(bytes(root)) - len(name)) + name

    # Shortest and longest sendable names, and the longest path in either position.
    # The destination starts dirty and is followed by guard bytes.
    longest = b"N"*57 + b".JPG"
    full = padded(longest, 263)
    for name, paths in ((b"a.JPG", (padded(b"a.JPG", 263),)), (longest, (full,)),
                        (longest, (padded(b"a.ARW", 263), full))):
        (root/name.decode()).write_bytes(original)
        card = record(*paths)
        memory = bytearray(b"\xff"*(c.sizeof(Photo)+64))
        card.photo = Photo.from_buffer(memory)
        assert card.prepare() == OK and card.opened == [name.decode()]
        at = Photo.name.offset
        assert memory[at:at+64] == name.ljust(64, b"\0")
        assert memory[c.sizeof(Photo):] == b"\xff"*64
        rc, body = card.send()
        assert rc == OK and unpack(body, name.decode()) == original and card.closed == 1

    # No terminator in either field, even when the last bytes look like a JPEG.
    rejected(record(padded(b"a.JPG", 264)), RECORD)
    rejected(record(full, b"x"*264), RECORD)
    rejected(record(b"", padded(b"a.JPG", 264)), RECORD)
    # Names of 62 to 64 characters, then paths too short or without a basename.
    for path in [padded(b"N"*n + b".JPG", 263) for n in (58, 59, 60)] + [
            b"G", b"JPG", b".JPG", b"/", b"/.JPG", b"/JPG", b"/a.JPG/"]:
        rejected(record(path), UNSUPPORTED)
    print("PASS: 6 selected originals, 26 rejections, 2 transfer failures, 1 cancel")
