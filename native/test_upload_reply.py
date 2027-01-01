"""Run with python3 native/test_upload_reply.py on macOS. No network or device I/O."""
import ctypes as c
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
UNKNOWN, WAITING, ACKNOWLEDGED, REJECTED = range(4)

class Session(c.Structure):
    _fields_ = [("id", c.c_uint64), ("tls_version", c.c_uint32), ("auth", c.c_uint32),
                ("peer_key", c.c_uint8 * 32), ("host", c.c_char_p)]

class Reply(c.Structure):
    _fields_ = [("outcome", c.c_int), ("http_status", c.c_int), ("private", c.c_uint64 * 512)]

def session(**kw):
    s = dict(id=7, tls_version=0x0304, auth=2, peer_key=(c.c_uint8 * 32)(*[9]*32),
             host=b"[fe80::1]:8770")
    return Session(**{**s, **kw})

def start(sent=True):
    r = Reply()
    assert lib.aa_reply_begin(r, session()) == WAITING
    if sent:
        assert lib.aa_reply_sent(r) == WAITING
    return r

def feed(r, data, step=None, s=None):
    step = step or max(len(data), 1)
    for i in range(0, len(data), step):
        part = data[i:i+step]
        assert lib.aa_reply_receive(r, s or session(), part, len(part)) == r.outcome
    return r.outcome

def reply(status="200 OK", body=b"", extra="", version="1.1"):
    return f"HTTP/{version} {status}\r\n{extra}Content-Length: {len(body)}\r\n\r\n".encode() + body

CHUNKED = (b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n"
           b"3;x=y\r\nabc\r\nA\r\n0123456789\r\n0\r\nT: v\r\n\r\n")
CONTINUE = b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n"

def test_acknowledged():
    for data in (reply(), reply(body=b"not a plist"), reply("200"), reply(version="1.0"), CHUNKED,
                 CONTINUE + reply(), reply(body=b"x"*16384), reply(extra="Connection: close\r\n")):
        for step in (None, 1, 7):
            r = start()
            assert feed(r, data, step) == ACKNOWLEDGED and r.http_status == 200
            assert lib.aa_reply_end(r, 0) == ACKNOWLEDGED  # later close changes nothing

def test_rejected():
    for status in ("302 Found", "304 Same", "400 Bad", "401 No", "406 Not Acceptable", "500 Oops"):
        body = b"" if status[:3] == "304" else b"why"
        for sent in (True, False):  # a receiver may reject before the whole body is sent
            r = start(sent)
            assert feed(r, reply(status, body), 1) == REJECTED and r.http_status == int(status[:3])
            assert lib.aa_reply_sent(r) == REJECTED and lib.aa_reply_end(r, 1) == REJECTED

def test_truncated():
    assert lib.aa_reply_end(start(), 0) == lib.aa_reply_end(start(), 1) == UNKNOWN
    for data in (reply(body=b"hello"), CHUNKED, CONTINUE + reply(), reply("406 No", b"no")):
        for cut in range(len(data)):
            for notify in (0, 1):
                r = start()
                assert feed(r, data[:cut]) == WAITING
                assert lib.aa_reply_end(r, notify) == UNKNOWN
                assert feed(r, data[cut:]) == UNKNOWN and lib.aa_reply_sent(r) == UNKNOWN

def test_request_not_sent():
    for data in (reply(), CHUNKED):
        r = start(sent=False)
        assert feed(r, data) == WAITING and lib.aa_reply_sent(r) == ACKNOWLEDGED
        r = start(sent=False)
        assert feed(r, data) == WAITING and lib.aa_reply_end(r, 1) == UNKNOWN
        assert r.http_status == 200 and lib.aa_reply_sent(r) == UNKNOWN

def test_close_delimited():
    for status, want in (("200 OK", ACKNOWLEDGED), ("500 Oops", REJECTED)):
        for body in (b"", b"text"):
            data = f"HTTP/1.1 {status}\r\n\r\n".encode() + body
            r = start()
            assert feed(r, data, 1) == WAITING and lib.aa_reply_end(r, 1) == want
            r = start()
            assert feed(r, data) == WAITING and lib.aa_reply_end(r, 0) == UNKNOWN
    r = start(sent=False)
    feed(r, b"HTTP/1.1 200 OK\r\n\r\n")
    assert lib.aa_reply_end(r, 1) == UNKNOWN
    assert feed(start(), b"HTTP/1.1 200 OK\r\n\r\n" + b"x"*16385) == UNKNOWN

def test_malformed():
    ok = reply(body=b"abc")
    bad = [ok + b"x", ok + ok, reply("406 No") + b"x", b"HTTP/2 200 OK\r\n", b"HTTP/1.1 2000\r\n",
           b"HTTP/1.1  200\r\n", b"HTTP/1.1 600 No\r\n", b"HTTP/1.1 099 No\r\n", b"HTTP/1.1 20\r\n",
           b"http/1.1 200 OK\r\n", b"HTTP/1.1 200 OK\n", b"\r\n", b"HTTP/1.1 101 Up\r\n\r\n",
           CONTINUE*5, CHUNKED.replace(b"/1.1", b"/1.0"), CHUNKED.replace(b"A\r\n0", b"9\r\n0"),
           CHUNKED.replace(b"3;", b"g;"), CHUNKED.replace(b"3;", b";"), CHUNKED.replace(b"3;", b"4001;"),
           CHUNKED.replace(b"T: v", b"T v"), CHUNKED.replace(b"Chunked", b"gzip, chunked"),
           reply("400 Bad", extra="Transfer-Encoding: Chunked\r\n")]
    bad += [reply(extra=e) for e in ("Content-Length: 0\r\n", "Transfer-Encoding: chunked\r\n",
            " folded: x\r\n", "a : b\r\n", "nocolon\r\n", ": x\r\n", "a: \0\r\n", "a: \x7f\r\n",
            "a: b\rc\r\n", "a: b\n", "a: " + "b"*1100 + "\r\n", "a: b\r\n"*64)]
    bad += [f"HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n".encode()
            for n in ("", "-1", "+1", "1 1", "1,1", "0x1", "16385", "9"*40)]
    bad += [reply("201 Created"), reply("202 Accepted"), reply("204 No Content")]  # complete, not 200
    for data in bad:
        for step in (None, 1):
            r = start()
            assert feed(r, data, step) == UNKNOWN, data[:80]
            assert feed(r, reply()) == UNKNOWN and lib.aa_reply_end(r, 1) == UNKNOWN

def test_session():
    zero, other = (c.c_uint8 * 32)(), (c.c_uint8 * 32)(*[8]*32)
    for bad in (dict(id=0), dict(tls_version=0x0302), dict(auth=0), dict(auth=3), dict(peer_key=zero)):
        r = Reply()
        assert lib.aa_reply_begin(r, session(**bad)) == UNKNOWN
        assert lib.aa_reply_sent(r) == UNKNOWN and feed(r, reply()) == UNKNOWN
    for changed in (session(id=8), session(peer_key=other)):
        assert feed(start(), reply(), s=changed) == UNKNOWN
    assert lib.aa_reply_begin(Reply(), None) == UNKNOWN
    assert lib.aa_reply_begin(None, session()) == lib.aa_reply_sent(None) == UNKNOWN
    assert lib.aa_reply_receive(None, session(), b"", 0) == lib.aa_reply_end(None, 1) == UNKNOWN
    assert lib.aa_reply_receive(start(), session(), None, 1) == UNKNOWN
    assert lib.aa_reply_receive(start(), None, b"", 0) == UNKNOWN
    assert lib.aa_reply_receive(start(), session(), None, 0) == WAITING
    assert feed(Reply(), reply()) == UNKNOWN  # zero-initialised is not started

with tempfile.TemporaryDirectory() as tmp:
    source = HERE / "upload_reply.c"
    flags = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror"]
    dylib = Path(tmp, "upload_reply.dylib")
    subprocess.run([*flags, "-O2", "-dynamiclib", source, "-o", dylib], check=True)
    lib = c.CDLL(str(dylib))
    R, S = c.POINTER(Reply), c.POINTER(Session)
    lib.aa_reply_begin.argtypes = [R, S]
    lib.aa_reply_sent.argtypes = [R]
    lib.aa_reply_receive.argtypes = [R, S, c.c_char_p, c.c_size_t]
    lib.aa_reply_end.argtypes = [R, c.c_int]
    for test in (test_acknowledged, test_rejected, test_truncated, test_request_not_sent,
                 test_close_delimited, test_malformed, test_session):
        test()
        print("PASS", test.__name__)
    fuzz = Path(tmp, "fuzz")
    subprocess.run([*flags, "-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                    HERE / "test_upload_reply.c", source, "-o", fuzz], check=True)
    print("PASS mutated replies:", subprocess.run([fuzz], check=True, timeout=60,
          capture_output=True, text=True).stdout.strip(), "under UBSan with guard pages")
    obj = Path(tmp, "upload_reply.o")
    subprocess.run([*flags, "-O2", "--target=aarch64-linux-gnu", "-ffreestanding", "-c", source,
                    "-o", obj], check=True)
    head = obj.read_bytes()[:20]
    assert head[:6] == b"\x7fELF\x02\x01" and head[18:20] == b"\xb7\x00"
    print("PASS AArch64 ELF object compiled, not linked or run")
