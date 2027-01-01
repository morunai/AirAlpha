"""Run with python3 native/test_negotiation.py on macOS. No network or device I/O."""
import ctypes as c
import plistlib
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
FAILED, IDLE, DISCOVERING, DISCOVERED, ASKING, ACCEPTED, REFUSED, CONSUMED = range(8)
JP2 = bytes.fromhex("0000000c6a5020200d0a870a") + bytes(range(256)) * 20
NAME = b"DSC01234.JPG"
UUID = b"01234567-89ab-4def-8123-456789ABCDEF"

class Session(c.Structure):
    _fields_ = [("id", c.c_uint64), ("tls_version", c.c_uint32), ("auth", c.c_uint32),
                ("peer_key", c.c_uint8 * 32), ("host", c.c_char_p)]

class Offer(c.Structure):
    _fields_ = [(f, c.c_char_p) for f in ("sender_name", "sender_model", "bundle_id",
                "sender_id", "transfer_id", "basename", "icon")] + [("icon_size", c.c_size_t),
                ("file_size", c.c_uint64)]

class Negotiation(c.Structure):
    _fields_ = [("state", c.c_int), ("http_status", c.c_int), ("receiver_name", c.c_char * 256),
                ("receiver_model", c.c_char * 128), ("private", c.c_uint64 * 4096)]

def session(**kw):
    s = dict(id=7, tls_version=0x0304, auth=2, peer_key=(c.c_uint8 * 32)(*[9]*32),
             host=b"[fe80::1]:8770")
    return Session(**{**s, **kw})

def offer(**kw):
    o = dict(sender_name=b"Sony A6700", sender_model=b"ILCE-6700", bundle_id=b"org.example.sender",
             sender_id=b"0123456789ab", transfer_id=UUID, basename=NAME)
    return Offer(**{**o, **kw})

def reply(body=b"", status="200 OK", extra="", length=None):
    length = len(body) if length is None else length
    return f"HTTP/1.1 {status}\r\n{extra}Content-Length: {length}\r\n\r\n".encode() + body

def chunked(body, size):
    parts = [body[i:i+size] for i in range(0, len(body), size)]
    return (b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n" +
            b"".join(b"%X;x=y\r\n%s\r\n" % (len(p), p) for p in parts) + b"0\r\nA: b\r\n\r\n")

def dumps(value):
    return plistlib.dumps(value, fmt=plistlib.FMT_BINARY)

def parse(raw, path):
    head, body = raw.split(b"\r\n\r\n", 1)
    lines = head.decode().split("\r\n")
    headers = dict(l.split(": ", 1) for l in lines[1:])
    assert lines[0] == f"POST {path} HTTP/1.1" and len(headers) == len(lines) - 1
    assert headers["Host"] == "[fe80::1]:8770" and int(headers["Content-Length"]) == len(body)
    assert headers["Content-Type"] == "application/octet-stream"
    return plistlib.loads(body, fmt=plistlib.FMT_BINARY), body

def start():
    n = Negotiation()
    lib.aa_negotiation_init(n)
    assert n.state == IDLE
    return n

def discover(n, s=None, cap=1024):
    out = c.create_string_buffer(cap)
    size = lib.aa_discover(n, s or session(), out, cap)
    return out.raw[:size]

def ask(n, o=None, s=None, cap=3072 + len(JP2)):
    out = c.create_string_buffer(cap)
    size = lib.aa_ask(n, s or session(), o or offer(), out, cap)
    return out.raw[:size]

def feed(n, data, step=None, s=None):
    for i in range(0, len(data), step or len(data)):
        part = data[i:i + (step or len(data))]
        state = lib.aa_receive(n, s or session(), part, len(part))
        assert state == n.state
    return n.state

PEER = dumps({"ReceiverComputerName": "Tuấn’s iPhone 📷", "ReceiverModelName": "iPhone17,1",
              "ReceiverMediaCapabilities": b'{"Version":1}', "ReceiverRecordData": b"z" * 5000})
CONSENT = dumps({"ReceiverComputerName": "iPhone", "ReceiverModelName": "iPhone17,1"})

def discovered():
    n = start()
    assert discover(n) and feed(n, reply(PEER)) == DISCOVERED
    return n

def asking():
    n = discovered()
    assert ask(n) and n.state == ASKING
    return n

def test_messages():
    n = start()
    body, raw = parse(discover(n), "/Discover")
    assert body == {} and n.state == DISCOVERING
    Path(tmp, "discover.plist").write_bytes(raw)
    for data in (reply(PEER), chunked(PEER, 700)):
        for step in (None, 1, 7):
            n = start()
            discover(n)
            assert feed(n, data, step) == DISCOVERED
            assert n.receiver_name.decode() == "Tuấn’s iPhone 📷"
            assert n.receiver_model == b"iPhone17,1"
    base = {"SenderComputerName": "Sony A6700", "SenderModelName": "ILCE-6700",
            "SenderID": "0123456789ab", "BundleID": "org.example.sender",
            "ConvertMediaFormats": False, "TransferID": {"id": UUID.decode()},
            "TransferType": {"files": {}},
            "Files": [{"FileName": "DSC01234.JPG", "FileType": "public.jpeg",
                       "FileBomPath": "./DSC01234.JPG", "FileIsDirectory": False,
                       "ShouldConvertMediaFormats": False}], "Items": []}
    for o, want in ((offer(), base),
                    (offer(icon=JP2, icon_size=len(JP2)),
                     {**base, "FileIcon": JP2})):
        body, raw = parse(ask(discovered(), o), "/Ask")
        assert body == want
        assert body["ConvertMediaFormats"] is False  # == cannot tell False from 0
        assert body["Files"][0]["ShouldConvertMediaFormats"] is False
        Path(tmp, "ask.plist").write_bytes(raw)
    # Declared JPEG size, at every integer width. Other fields are unchanged.
    for size in (1, 255, 256, 65535, 65536, 5000000, 2**32 - 1, 2**32, 2**33 - 1):
        body, raw = parse(ask(discovered(), offer(file_size=size)), "/Ask")
        assert body == {**base, "Files": [{**base["Files"][0], "FileSize": size}]}
        assert type(body["Files"][0]["FileSize"]) is int
        Path(tmp, "ask.plist").write_bytes(raw)
        subprocess.run(["plutil", "-lint", "-s", Path(tmp, "ask.plist")], check=True)
    # Longest legal fields fit the documented buffer.
    long = offer(sender_name=b"n"*63, sender_model=b"m"*63, bundle_id=b"b"*63,
                 basename=b"x"*57 + b".jpg", file_size=2**33 - 1)
    assert ask(discovered(), long, cap=3072)
    for f in ("discover", "ask"):
        subprocess.run(["plutil", "-lint", "-s", Path(tmp, f + ".plist")], check=True)

def test_consent():
    for data in (reply(CONSENT), reply(), chunked(CONSENT, 9),
                 b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n" + reply(CONSENT)):
        n = asking()
        assert feed(n, data, 3) == ACCEPTED
        assert lib.aa_take_consent(n, session()) == NAME and n.state == CONSUMED
        assert lib.aa_take_consent(n, session()) is None
    for status in ("201 Created", "204 No Content", "302 Found", "400 Bad", "401 No",
                   "406 Not Acceptable", "500 Oops"):
        n = asking()
        assert feed(n, reply(CONSENT, status)) == REFUSED and n.http_status == int(status[:3])
        assert feed(n, reply(CONSENT)) == REFUSED
        assert lib.aa_take_consent(n, session()) is None and not ask(n)
    # No consent before a complete reply.
    for cut in range(len(reply(CONSENT))):
        n = asking()
        if cut:
            feed(n, reply(CONSENT)[:cut])
        assert n.state == ASKING and lib.aa_take_consent(n, session()) is None
        assert n.state == FAILED
    # Cancel after acceptance revokes it.
    n = asking()
    feed(n, reply())
    lib.aa_abort(n)
    assert lib.aa_take_consent(n, session()) is None

BAD_SESSIONS = [dict(id=0), dict(tls_version=0), dict(tls_version=0x0302), dict(tls_version=0x0305),
                dict(auth=0), dict(auth=4), dict(peer_key=(c.c_uint8 * 32)()), dict(host=None),
                dict(host=b""), dict(host=b"a\r\nX: y"), dict(host=b"fe80::1%awdl0")]

def test_authentication():
    other = (c.c_uint8 * 32)(*[8]*32)
    assert not discover(n := start(), Session()) and n.state == FAILED
    assert discover(start(), session(auth=3))  # AA_AUTH_OPEN, only on request
    for bad in BAD_SESSIONS:
        bad = session(**bad)
        assert not discover(n := start(), bad) and n.state == FAILED
        assert not discover(n)  # failure is sticky
        assert not ask(n := discovered(), s=bad) and n.state == FAILED
        assert feed(asking(), reply(), s=bad) == FAILED
        n = asking()
        feed(n, reply())
        assert lib.aa_take_consent(n, bad) is None and n.state == FAILED
    # A new connection may ask, a different peer may not.
    assert ask(discovered(), s=session(id=8))
    assert not ask(n := discovered(), s=session(peer_key=other)) and n.state == FAILED
    for changed in (session(id=8), session(peer_key=other)):
        assert feed(asking(), reply(), s=changed) == FAILED
        n = asking()
        feed(n, reply())
        assert lib.aa_take_consent(n, changed) is None and n.state == FAILED

def test_arguments():
    for bad in (dict(sender_name=None), dict(sender_name=b""), dict(sender_name=b"x"*64),
                dict(sender_model=b"a\n"), dict(bundle_id="é".encode()), dict(sender_id=b"0123"),
                dict(sender_id=b"0123456789AB"), dict(transfer_id=UUID[:-1]),
                dict(transfer_id=UUID + b"0"), dict(basename=b"../x.jpg"), dict(basename=b"x.ARW"),
                dict(icon=b"\xff\xd8" + b"x"*20, icon_size=22), dict(icon=JP2),
                dict(icon_size=5), dict(file_size=2**33), dict(file_size=2**64 - 1)):
        assert not ask(n := discovered(), offer(**bad)) and n.state == FAILED
    need = len(ask(discovered()))
    for cap in (0, 511, 512, 600, need - 1):
        assert not ask(n := discovered(), cap=cap) and n.state == FAILED
    assert not discover(start(), cap=520)
    assert not ask(start())              # Ask requires Discover
    n = asking()
    assert not ask(n) and n.state == FAILED
    assert feed(start(), reply()) == FAILED

def test_malformed():
    ok = reply(CONSENT)
    bad = [ok + b"x", ok + ok, b"HTTP/2 200 OK\r\n\r\n", b"HTTP/1.1 2000\r\n", b"HTTP/1.1  200\r\n",
           b"HTTP/1.1 200 OK\n", b"HTTP/1.1 200 OK\r\n\r\n", b"\r\n", b"HTTP/1.1 101 Up\r\n\r\n",
           reply(length=-1), reply(length="+1"), reply(length="1 1"), reply(length=""),
           reply(length=16385), reply(length="9"*40),
           reply(CONSENT, extra=f"Content-Length: {len(CONSENT)}\r\n"),
           reply(CONSENT, extra="Transfer-Encoding: chunked\r\n"),
           reply(CONSENT, extra="Content-Encoding: gzip\r\n"),
           reply(CONSENT, extra=" folded: x\r\n"), reply(CONSENT, extra="Content-Length : 1\r\n"),
           reply(CONSENT, extra="nocolon\r\n"), reply(CONSENT, extra="a: \0\r\n"),
           reply(CONSENT, extra="a: b\rc\r\n"), reply(CONSENT, extra="a: " + "b"*1100 + "\r\n"),
           reply(CONSENT, extra="a: b\r\n"*70), b"HTTP/1.1 100 C\r\n\r\n"*5,
           chunked(CONSENT, 9).replace(b"9;x=y", b"8;x=y", 1),
           chunked(b"x"*20000, 9000), b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n",
           reply(b"not a plist"), reply(dumps(["list"])), reply(b"<plist><dict/></plist>")]
    for data in bad:
        for step in (None, 1):
            n = asking()
            # Stop at the first failure, as an adapter would.
            for i in range(0, len(data), step or len(data)):
                if n.state not in (ASKING, ACCEPTED):
                    break
                feed(n, data[i:i + (step or len(data))])
            assert n.state == FAILED, data[:80]
            assert lib.aa_take_consent(n, session()) is None
    for body in (b"", dumps({}), dumps({"ReceiverModelName": "x"}), dumps({"ReceiverComputerName": ""}),
                 dumps({"ReceiverComputerName": 5}), dumps({"ReceiverComputerName": "x"*256}),
                 dumps({"ReceiverComputerName": "ok", "ReceiverModelName": []})):
        n = start()
        discover(n)
        assert feed(n, reply(body)) == FAILED
    n = start()
    discover(n)
    assert feed(n, reply(dumps({"ReceiverComputerName": "a\n\u202eb"}))) == DISCOVERED
    assert n.receiver_name == b"a??b"

with tempfile.TemporaryDirectory() as tmp:
    sources = [HERE / "negotiation.c", HERE / "upload.c"]
    flags = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2"]
    dylib = Path(tmp, "negotiation.dylib")
    subprocess.run([*flags, "-dynamiclib", *sources, "-o", dylib], check=True)
    lib = c.CDLL(str(dylib))
    N, S = c.POINTER(Negotiation), c.POINTER(Session)
    lib.aa_negotiation_init.argtypes = lib.aa_abort.argtypes = [N]
    lib.aa_negotiation_init.restype = lib.aa_abort.restype = None
    lib.aa_discover.argtypes = [N, S, c.c_char_p, c.c_size_t]
    lib.aa_ask.argtypes = [N, S, c.POINTER(Offer), c.c_char_p, c.c_size_t]
    lib.aa_discover.restype = lib.aa_ask.restype = c.c_size_t
    lib.aa_receive.argtypes = [N, S, c.c_char_p, c.c_size_t]
    lib.aa_take_consent.argtypes = [N, S]
    lib.aa_take_consent.restype = c.c_char_p
    tests = [test_messages, test_consent, test_authentication, test_arguments, test_malformed]
    for test in tests:
        test()
        print("PASS", test.__name__)
    seeds = [Path(tmp, "length.bin"), Path(tmp, "chunked.bin")]
    small = dumps({"ReceiverComputerName": "Tuấn’s iPhone", "ReceiverModelName": "iPhone17,1"})
    seeds[0].write_bytes(reply(small))
    seeds[1].write_bytes(chunked(small, 50))
    fuzz = Path(tmp, "fuzz")
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g",
                    "-fsanitize=undefined", "-fno-sanitize-recover=all",
                    HERE / "test_negotiation.c", *sources, "-o", fuzz], check=True)
    print("PASS", subprocess.run([fuzz, *seeds], check=True, timeout=60, capture_output=True,
                                 text=True).stdout.strip(), "under UBSan with guard pages")
