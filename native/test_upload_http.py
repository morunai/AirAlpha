"""Run with python3 native/test_upload_http.py on macOS. No network or device I/O."""
import ctypes as c
import os
import plistlib
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

HERE = Path(__file__).parent
FAILED, ACCEPTED, REFUSED, CONSUMED = 0, 5, 6, 7
OK, ARGUMENT, TRANSFER, CONSENT = 0, -1, -6, -8
NAME = b"DSC01234.JPG"
UUID = b"01234567-89ab-4def-8123-456789ABCDEF"
PSEUD, TOKEN = b"pseud:abcdefghijklmnopqrst-_", b"0123456789ABCDEF" * 4
BLOCK = 128 * 1024
OVERHEAD = 3*76 + 2 + 3 + len(NAME) + 11  # cpio bytes around the JPEG, before padding
SINK = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_void_p, c.c_size_t)

def fatal(u):
    """ctypes only prints an exception raised in a callback, so stop the run here."""
    traceback.print_exception(u.exc_type, u.exc_value, u.exc_traceback)
    sys.stderr.flush()
    os._exit(1)

sys.unraisablehook = fatal

class Session(c.Structure):
    _fields_ = [("id", c.c_uint64), ("tls_version", c.c_uint32), ("auth", c.c_uint32),
                ("peer_key", c.c_uint8 * 32), ("host", c.c_char_p)]

class Offer(c.Structure):
    _fields_ = [(f, c.c_char_p) for f in ("sender_name", "sender_model", "bundle_id",
                "sender_id", "transfer_id", "basename", "icon")] + [("icon_size", c.c_size_t),
                ("file_size", c.c_uint64)]

class Negotiation(c.Structure):
    _fields_ = [("state", c.c_int), ("private", c.c_uint64 * 4096)]

class Snapshot(c.Structure):
    _fields_ = [("data", c.c_char_p), ("bytes", c.c_uint64), ("body_bytes", c.c_uint64),
                ("name", c.c_uint8 * 64)]

class Ids(c.Structure):
    _fields_ = [(f, c.c_char_p) for f in ("transfer_id", "pseudonym", "push_token")]

def session(**kw):
    return Session(**{**dict(id=7, tls_version=0x0304, auth=2, host=b"[fe80::1]:8770",
                             peer_key=(c.c_uint8 * 32)(*[9]*32)), **kw})

def ids(**kw):
    return Ids(**{**dict(transfer_id=UUID, pseudonym=PSEUD, push_token=TOKEN), **kw})

def jpeg(size):
    return (b"\xff\xd8" + bytes(range(256)) * (size // 256 + 1))[:size]

def snapshot(data=jpeg(5000), name=NAME, **kw):
    return Snapshot(**{**dict(data=data, bytes=len(data), name=(c.c_uint8 * 64)(*name),
                              body_bytes=lib.aa_body_size(name, len(data))), **kw})

def negotiation(answer=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", name=NAME, transfer_id=UUID,
                file_size=0):
    """A real /Discover and /Ask exchange, up to the given answer."""
    n, out = Negotiation(), c.create_string_buffer(4096)
    lib.aa_negotiation_init(c.byref(n))
    assert lib.aa_discover(c.byref(n), c.byref(session()), out, 4096)
    peer = plistlib.dumps({"ReceiverComputerName": "iPhone"}, fmt=plistlib.FMT_BINARY)
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(peer) + peer
    lib.aa_receive(c.byref(n), c.byref(session()), reply, len(reply))
    offer = Offer(b"A6700", b"ILCE-6700", b"org.example.sender", b"0123456789ab",
                  transfer_id, name, None, 0, file_size)
    assert lib.aa_ask(c.byref(n), c.byref(session()), c.byref(offer), out, 4096)
    if answer:
        lib.aa_receive(c.byref(n), c.byref(session()), answer, len(answer))
    return n

def ref(x):
    return None if x is None else c.byref(x)

def send(n, s=None, shot=None, i=None, fail_at=0):
    out, writes = bytearray(), 0
    def sink(ctx, p, size):
        nonlocal writes
        writes += 1
        assert ctx == 99 and size and writes <= (fail_at or writes)  # nothing after an error
        # A failing write may have put some bytes on the wire.
        out.extend(c.string_at(p, size // 2 if writes == fail_at else size))
        return -1 if writes == fail_at else 0
    rc = lib.aa_upload_http(ref(n), ref(s or session()), ref(shot or snapshot()),
                            ref(i or ids()), 99, SINK(sink))
    return rc, bytes(out), writes

def parse(raw):
    """Strict request parser. Returns headers and the chunk list."""
    top, rest = raw.split(b"\r\n\r\n", 1)
    lines = top.decode("ascii").split("\r\n")
    headers = [tuple(l.split(": ", 1)) for l in lines[1:]]
    chunks = []
    while True:
        size, rest = rest.split(b"\r\n", 1)
        assert size == b"%x" % int(size, 16)
        size = int(size, 16)
        assert rest[size:size+2] == b"\r\n"
        if not size:
            assert rest == b"\r\n"
            return lines[0], headers, chunks
        chunks.append(rest[:size])
        rest = rest[size+2:]

def plain_body(shot):
    body = bytearray()
    def sink(_, p, n):
        body.extend(c.string_at(p, n))
        return 0
    assert lib.aa_snapshot_upload(c.byref(shot), None, SINK(sink)) == OK
    return bytes(body)

def test_request():
    # Includes archives of exactly one and two blocks, and one 512-byte unit more.
    sizes = [1, 5000, BLOCK-OVERHEAD, BLOCK-OVERHEAD+1, 2*BLOCK-OVERHEAD, 3*BLOCK+77]
    for size in sizes:
        data = jpeg(size)
        n, shot = negotiation(), snapshot(data)
        rc, raw, _ = send(n, shot=shot)
        assert rc == OK and n.state == CONSUMED
        line, headers, chunks = parse(raw)
        body = b"".join(chunks)
        assert line == "POST /Upload HTTP/1.1"
        assert headers == [
            ("Host", "[fe80::1]:8770"), ("User-Agent", "AirDrop/1.0"),
            ("TotalBytes", str(len(body))), ("Content-Type", "application/x-dvzip"),
            ("SenderPseudonym", PSEUD.decode()), ("SenderPushToken", TOKEN.decode()),
            ("TransferID", UUID.decode()), ("Connection", "keep-alive"),
            ("Transfer-Encoding", "chunked")]
        assert body == plain_body(shot) and len(body) == shot.body_bytes
        # One whole dvzip block per chunk, as in PR 207.
        for k, chunk in enumerate(chunks):
            assert int.from_bytes(chunk[:4], "big") == 0x80000000 | len(chunk)-4
            assert len(chunk) == 4+BLOCK or k == len(chunks)-1
        assert len(chunks) == -(-(size+OVERHEAD) // BLOCK)
        assert subprocess.run(["/usr/bin/tar", "-xOf", "-", "./" + NAME.decode()],
                              input=b"".join(x[4:] for x in chunks), capture_output=True,
                              check=True).stdout == data
    rc, raw, _ = send(negotiation(), i=Ids(UUID))
    assert rc == OK and [h for h, _ in parse(raw)[1] if h.startswith("Sender")] == []
    # The longest legal host, name and identifiers fit.
    name = b"x"*57 + b".jpg"
    rc, raw, _ = send(negotiation(name=name), session(host=b"h"*63), snapshot(name=name))
    assert rc == OK and parse(raw)[1][0] == ("Host", "h"*63)

def test_consent():
    nothing = (CONSENT, b"", 0)
    n = negotiation()
    assert send(n)[0] == OK
    assert send(n) == nothing and n.state == FAILED  # once only
    idle = Negotiation()
    lib.aa_negotiation_init(c.byref(idle))
    assert send(idle) == nothing and send(None) == nothing
    assert send(negotiation(answer=None)) == nothing
    n = negotiation(answer=b"HTTP/1.1 406 No\r\n\r\n")
    assert n.state == REFUSED and send(n) == nothing and n.state == REFUSED
    n = negotiation()
    lib.aa_abort(c.byref(n))
    assert send(n) == nothing
    # Another connection, another key, unverified, or an unusable host.
    for bad in (dict(id=8), dict(peer_key=(c.c_uint8 * 32)(*[8]*32)), dict(auth=0),
                dict(tls_version=0x0302), dict(host=None), dict(host=b"a\r\nX: y"),
                dict(host=b"a\nb"), dict(host=b"a b")):
        n = negotiation()
        assert send(n, session(**bad)) == nothing and n.state == FAILED
        assert send(n) == nothing
    n = negotiation()
    assert lib.aa_upload_http(c.byref(n), None, c.byref(snapshot()), c.byref(ids()), None,
                              SINK(lambda *_: 1/0)) == CONSENT and n.state == FAILED
    # Accepted for one filename, snapshot holds another.
    for name in (b"DSC01235.JPG", b"DSC01234.jpg", b"DSC01234.JPG.JPG", b"DSC0123"):
        n = negotiation()
        assert send(n, shot=snapshot(name=name)) == nothing and n.state == FAILED
        assert send(n) == nothing
    for raw in (b"", b"A"*64, NAME + b"x"*(64-len(NAME)), b"a\r\nX: y.JPG"):
        n = negotiation()
        shot = snapshot()
        shot.name = (c.c_uint8 * 64)(*raw)
        assert send(n, shot=shot) == nothing and n.state == FAILED

def test_file_size():
    nothing = (CONSENT, b"", 0)
    data = jpeg(5000)
    body = lib.aa_body_size(NAME, 5000)
    # Same name, valid snapshot, other length. 5001 has the same dvzip size, so
    # only the JPEG length can tell it apart.
    assert lib.aa_body_size(NAME, 5001) == body
    for size in (1, 4999, 5001, BLOCK, body):
        n, shot = negotiation(file_size=5000), snapshot(jpeg(size))
        assert n.state == ACCEPTED
        assert send(n, shot=shot) == nothing and n.state == FAILED
        assert send(n, shot=snapshot(data)) == nothing  # the right one is too late
        assert send(negotiation(file_size=size), shot=shot)[0] == OK
    # Declaring the dvzip size instead of the JPEG size is refused.
    assert send(negotiation(file_size=body), shot=snapshot(data)) == nothing
    # The declared size changes nothing in the request. Undeclared is not checked.
    want = send(negotiation(), shot=snapshot(data))
    assert want[0] == OK and send(negotiation(file_size=5000), shot=snapshot(data)) == want
    # Known limit: different content of the same name and length is sent.
    swapped = data[:-1] + bytes([data[-1] ^ 1])
    rc, raw, _ = send(negotiation(file_size=5000), shot=snapshot(swapped))
    assert rc == OK and swapped in b"".join(parse(raw)[2])

def test_transfer_id():
    nothing = (CONSENT, b"", 0)
    other = b"fedcba98-89ab-4def-8123-456789ABCDEF"
    # Valid IDs that differ from /Ask: all of it, each end, and letter case only.
    for bad in (other, b"1" + UUID[1:], UUID[:-1] + b"0", UUID.lower(), UUID.upper()):
        n = negotiation()
        assert n.state == ACCEPTED
        assert send(n, i=ids(transfer_id=bad)) == nothing and n.state == FAILED
        assert send(n) == nothing  # the right ID cannot revive the consent
    # The caller reuses its buffer after /Ask, before or after the reply.
    ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    for early in (True, False):
        for reuse in (True, False):
            buf = c.create_string_buffer(UUID)
            n = negotiation(answer=None if early else ok, transfer_id=c.cast(buf, c.c_char_p))
            buf.value = other
            if early:
                lib.aa_receive(c.byref(n), c.byref(session()), ok, len(ok))
            assert n.state == ACCEPTED
            if reuse:
                assert send(n, i=Ids(c.cast(buf, c.c_char_p))) == nothing and n.state == FAILED
                assert send(n) == nothing
            else:
                rc, raw, _ = send(n)
                assert rc == OK and n.state == CONSUMED
                assert ("TransferID", UUID.decode()) in parse(raw)[1]

def test_arguments():
    nothing = (ARGUMENT, b"", 0)
    bad_ids = [dict(transfer_id=v) for v in (None, b"", UUID[:-1], UUID + b"0", UUID + b"\r\n",
               UUID[:-2] + b"\r\n", UUID.replace(b"-", b"0"), b"g" + UUID[1:])]
    bad_ids += [dict(pseudonym=v) for v in (b"", PSEUD[:-1], PSEUD + b"a", PSEUD[6:],
                PSEUD[:-2] + b"\r\n", PSEUD[:-1] + b"\n", PSEUD[:-1] + b" ", PSEUD[:-1] + b":",
                PSEUD[:-1] + b"\xff", PSEUD + b"\r\nX: y")]
    bad_ids += [dict(push_token=v) for v in (b"", TOKEN[:-1], TOKEN + b"0", TOKEN[:-1] + b"g",
                TOKEN[:-2] + b"\r\n", TOKEN + b"\r\nX: y")]
    cases = [dict(i=ids(**b)) for b in bad_ids]
    size = lib.aa_body_size(NAME, 5000)
    for change in (dict(data=None), dict(bytes=0), dict(bytes=1 << 33), dict(body_bytes=0),
                   dict(body_bytes=size-1), dict(body_bytes=size+1)):
        shot = snapshot()
        for key, value in change.items():
            setattr(shot, key, value)
        cases.append(dict(shot=shot))
    for case in cases:
        n = negotiation()
        assert send(n, **case) == nothing and n.state == FAILED
        assert send(n) == (CONSENT, b"", 0)  # the consent is gone
    for args in ((None, c.byref(ids()), SINK(lambda *_: 1/0)),
                 (c.byref(snapshot()), None, SINK(lambda *_: 1/0)),
                 (c.byref(snapshot()), c.byref(ids()), SINK())):
        n = negotiation()
        assert lib.aa_upload_http(c.byref(n), c.byref(session()), *args[:2], None,
                                  args[2]) == ARGUMENT and n.state == FAILED

def test_partial():
    shot = snapshot(jpeg(BLOCK + 100))
    rc, whole, writes = send(negotiation(), shot=shot)
    assert rc == OK and writes > 30
    for k in range(1, writes + 1):
        n = negotiation()
        rc, raw, count = send(n, shot=shot, fail_at=k)
        assert rc == TRANSFER and count == k and n.state == FAILED
        assert len(raw) < len(whole) and whole.startswith(raw)
        assert send(n) == (CONSENT, b"", 0)  # no retry on the old consent

with tempfile.TemporaryDirectory() as tmp:
    flags = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2"]
    obj = Path(tmp, "upload_http.o")
    subprocess.run([*flags, "--target=aarch64-none-elf", "-ffreestanding", "-c",
                    HERE / "upload_http.c", "-o", obj], check=True)
    header = obj.read_bytes()[:20]  # ELF64, little endian, EM_AARCH64
    assert header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\xb7\x00"
    print("PASS ARM64 object")
    for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                                "-fsanitize-trap=undefined"])):
        dylib = Path(tmp, name + ".dylib")
        subprocess.run([*flags, *extra, "-dynamiclib", "-o", dylib, *(HERE / f for f in (
            "upload_http.c", "negotiation.c", "snapshot.c", "playback.c", "upload.c"))], check=True)
        lib = c.CDLL(str(dylib))
        P = c.c_void_p
        lib.aa_negotiation_init.argtypes = lib.aa_abort.argtypes = [P]
        lib.aa_discover.argtypes = [P, P, P, c.c_size_t]
        lib.aa_ask.argtypes = [P, P, P, P, c.c_size_t]
        lib.aa_discover.restype = lib.aa_ask.restype = c.c_size_t
        lib.aa_receive.argtypes = [P, P, c.c_char_p, c.c_size_t]
        lib.aa_body_size.argtypes = [c.c_char_p, c.c_uint64]
        lib.aa_body_size.restype = c.c_uint64
        lib.aa_snapshot_upload.argtypes = [P, P, SINK]
        lib.aa_upload_http.argtypes = [P, P, P, P, P, SINK]
        for test in (test_request, test_consent, test_file_size, test_transfer_id,
                     test_arguments, test_partial):
            test()
            print("PASS", name, test.__name__)
